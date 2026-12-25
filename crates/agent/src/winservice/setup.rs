// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! `--install` on Windows: make this computer's agent the service, or change nothing.
use std::io::{Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use winreg::enums::*;
use winreg::RegKey;

use super::scm;
use crate::relaycred;

/// How long the hub has to hear from the new service.
const TRIAL: Duration = Duration::from_secs(120);
/// In the service's folder until the hub has answered it.
const MARK: &str = "service-trial";
/// What makes the device the same one to its hub, and what the hub set on it.
const STATE: [&str; 11] = [
    "relay.cred", "device-mldsa.key", "hub-move.json", "hub-keys.json", "lan-password", "schedules.json", "sleep_prior", "gov-policy.json", "gov-audit.jsonl",
    "gov-audit.sent", "gov-used.json",
];
const MAX_STATE: u64 = 64 * 1024 * 1024;
const NO_WINDOW: u32 = 0x0800_0000;
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// Exit codes `ask` can put in words when it could not see the output (a consent prompt was in
/// between).
pub const NOT_ADMIN: i32 = 10;
pub const NO_CREDENTIAL: i32 = 11;
pub const NOT_HEARD: i32 = 12;
pub const FAILED: &str = "ITAI-SETUP failed: ";

/// From the registry: an administrator's prompt keeps environment variables its user can set.
fn machine_dir(key: &str, value: &str, otherwise: &str) -> PathBuf {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value::<String, _>(value))
        .map(PathBuf::from)
        .ok()
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| otherwise.into())
}

pub fn program_files() -> PathBuf {
    machine_dir(r"SOFTWARE\Microsoft\Windows\CurrentVersion", "ProgramFilesDir", r"C:\Program Files")
}

fn system32() -> PathBuf {
    machine_dir(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "SystemRoot", r"C:\Windows").join("System32")
}

/// SYSTEM's own profile: only SYSTEM and administrators can open it.
pub fn system_home() -> PathBuf {
    system32().join(r"config\systemprofile")
}

fn program() -> PathBuf {
    program_files().join("IT-AI").join("it-ai.exe")
}

/// A Windows tool by its full path, so nothing beside this program is run in its place.
fn tool(exe: &str, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(system32().join(exe)).args(args).creation_flags(NO_WINDOW).stdin(std::process::Stdio::null()).output().ok()?;
    o.status.success().then(|| crate::entrytoken::decode_output(&o.stdout))
}

pub fn is_admin() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut t: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return false;
        }
        let (mut e, mut n) = (TOKEN_ELEVATION { TokenIsElevated: 0 }, 0);
        let ok = GetTokenInformation(t, TokenElevation, (&raw mut e).cast(), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut n);
        CloseHandle(t);
        ok != 0 && e.TokenIsElevated != 0
    }
}

/// A plain file or folder: not a link or junction, which would make an administrator read or
/// write somewhere else.
fn plain(p: &Path) -> bool {
    const REPARSE: u32 = 0x400;
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & REPARSE == 0)
}

fn read_state(p: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(m) if !m.is_file() || !plain(p) || m.len() > MAX_STATE => return Err(std::io::Error::other("not a plain file")),
        Ok(_) => {}
    }
    let mut b = Vec::new();
    std::fs::File::open(p)?.take(MAX_STATE).read_to_end(&mut b)?;
    Ok(Some(b))
}

#[derive(Default)]
struct Undo {
    made: Vec<PathBuf>,
    /// (kept aside, where it was)
    moved: Vec<(PathBuf, PathBuf)>,
    /// The service's command line before, when there was one.
    was: Option<String>,
    service: bool,
}

impl Undo {
    fn put(&mut self, p: &Path, b: &[u8]) -> std::io::Result<()> {
        if std::fs::symlink_metadata(p).is_ok() {
            // Renaming works on a program that is running; writing over it does not.
            let aside = p.with_file_name(format!("{}.before-{}", p.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
            std::fs::rename(p, &aside)?;
            self.moved.push((aside, p.to_path_buf()));
        }
        self.made.push(p.to_path_buf());
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(p)?;
        f.write_all(b)?;
        f.sync_all()
    }

    fn undo(self) {
        if self.service {
            let _ = scm::stop();
            if self.was.is_none() {
                let _ = scm::delete();
            }
        }
        for p in &self.made {
            let _ = std::fs::remove_file(p);
        }
        for (aside, p) in &self.moved {
            let _ = std::fs::rename(aside, p);
        }
        if let Some(l) = &self.was {
            let _ = scm::put(l).and_then(|_| scm::start());
        }
    }

    fn keep(self) {
        for (aside, _) in &self.moved {
            let _ = std::fs::remove_file(aside);
        }
    }
}

/// The agent arguments an autostart of this user already runs with (its hub and its name).
fn saved_args() -> Option<Vec<String>> {
    let run = RegKey::predef(HKEY_CURRENT_USER).open_subkey(RUN_KEY).and_then(|k| k.get_value::<String, _>("IT-AI")).ok();
    let from_run = run.map(|l| super::split_line(&l).into_iter().skip(1).collect::<Vec<_>>());
    let from_task = || {
        let t = crate::entrytoken::parse_task_xml(&tool("schtasks.exe", &["/Query", "/TN", "IT-AI", "/XML"])?)?;
        Some(super::split_line(&t.arguments))
    };
    from_run.or_else(from_task).map(relaycred::strip_persist_args)
}

struct Plan {
    args: Vec<String>,
    /// The folder of the agent this computer runs now, or would.
    from: PathBuf,
    hub: Option<String>,
    token: Option<String>,
}

type Failure = (i32, String);

fn install(u: &mut Undo, p: &Plan, port: u16) -> Result<(), Failure> {
    let e = |what: &str| {
        let what = what.to_string();
        move |e: std::io::Error| (1, format!("{what}: {e}"))
    };
    let (theirs, dir) = (p.from.join(".it-ai"), system_home().join(".it-ai"));
    let same = theirs == dir;
    let have = plain(&theirs);
    // A new enrollment replaces the identity; without one the device keeps what it has.
    let own = |f: &Path| relaycred::load(f).is_some_and(|c| c.device.is_some());
    if p.hub.is_some() && p.token.is_none() && !own(&relaycred::path_in(&p.from)) && !own(&dir.join("relay.cred")) {
        return Err((NO_CREDENTIAL, "this computer has no credential for its hub yet: use the install command from the hub's dashboard, which carries a token".into()));
    }
    let me = std::env::current_exe().and_then(std::fs::read).map_err(e("this program"))?;
    if let Some(l) = scm::line() {
        u.was = Some(l);
        u.service = true;
        scm::stop().map_err(e("the service that is there"))?;
    }
    let exe = program();
    std::fs::create_dir_all(exe.parent().unwrap_or(&exe)).map_err(e("Program Files"))?;
    if !plain(exe.parent().unwrap_or(&exe)) {
        return Err((1, "the folder in Program Files is a link".into()));
    }
    u.put(&exe, &me).map_err(e("the program"))?;
    std::fs::create_dir_all(&dir).map_err(e("the service's folder"))?;
    if have && !same {
        for n in STATE.iter().filter(|n| p.token.is_none() || !matches!(**n, "relay.cred" | "hub-move.json")) {
            if let Some(b) = read_state(&theirs.join(n)).map_err(e(n))? {
                u.put(&dir.join(n), &b).map_err(e(n))?;
            }
        }
    }
    if let (Some(hub), Some(t)) = (&p.hub, &p.token) {
        let c = relaycred::CredFile { hub: relaycred::normalize_hub(hub), enroll: Some(t.clone()), device: None };
        let b = serde_json::to_vec(&c).map_err(|x| (1, x.to_string()))?;
        u.put(&dir.join("relay.cred"), &b).map_err(e("the credential"))?;
        if let Ok(Some(_)) = read_state(&dir.join("hub-move.json")) {
            u.put(&dir.join("hub-move.json"), b"{}").map_err(e("hub-move.json"))?;
        }
    }
    if p.hub.is_some() {
        u.put(&dir.join(MARK), b"").map_err(e(MARK))?;
    }
    scm::put(&super::command_line(&exe.to_string_lossy(), &p.args)).map_err(e("Windows did not accept the service"))?;
    u.service = true;
    crate::firewall::allow_lan_direct(port);
    scm::start().map_err(e("Windows did not start the service"))
}

/// Every sign-in autostart of an agent on this computer, for whoever is signed in.
fn drop_autostarts() {
    let users = RegKey::predef(HKEY_USERS);
    for sid in users.enum_keys().flatten() {
        if let Ok(k) = users.open_subkey_with_flags(format!(r"{sid}\{RUN_KEY}"), KEY_SET_VALUE) {
            for n in ["IT-AI", "HaiveControl"] {
                let _ = k.delete_value(n);
            }
        }
    }
    let _ = tool("schtasks.exe", &["/Delete", "/TN", "IT-AI", "/F"]);
}

/// End the agents that ran before: two of one computer would take its hub connection from
/// each other.
fn stop_others() {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE};
    let keep: Vec<u16> = program().as_os_str().encode_wide().collect();
    let keep = String::from_utf16_lossy(&keep).to_lowercase();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut pe);
        while more != 0 {
            let n = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
            let name = std::ffi::OsString::from_wide(&pe.szExeFile[..n]).to_string_lossy().into_owned();
            if super::is_agent_name(&name) && pe.th32ProcessID != std::process::id() {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, 0, pe.th32ProcessID);
                if !h.is_null() {
                    let (mut b, mut len) = (vec![0u16; 32768], 32768u32);
                    let known = QueryFullProcessImageNameW(h, 0, b.as_mut_ptr(), &mut len) != 0;
                    let path = String::from_utf16_lossy(&b[..if known { len as usize } else { 0 }]).to_lowercase();
                    if known && path != keep {
                        println!("stopping the agent that ran before ({path})");
                        TerminateProcess(h, 0);
                    }
                    CloseHandle(h);
                }
            }
            more = Process32NextW(snap, &mut pe);
        }
        CloseHandle(snap);
    }
}

fn go(args: Vec<String>, from: Option<String>, hub: Option<String>, token: Option<String>, lan: bool, port: u16) -> Result<(), Failure> {
    if !is_admin() {
        return Err((NOT_ADMIN, "this needs an administrator: open Command Prompt or PowerShell with \"Run as administrator\" and run it again".into()));
    }
    let mut p = Plan { args, from: from.map(PathBuf::from).unwrap_or_else(|| crate::persistence::home().into()), hub, token };
    // Nothing said about a hub: as the agent that is installed here.
    if p.hub.is_none() && !lan {
        if !p.args.is_empty() {
            return Err((1, "say which hub: add --relay and its address, or use --install alone to keep what is installed".into()));
        }
        p.args = saved_args().filter(|a| !a.is_empty()).or_else(|| scm::line().map(|l| super::split_line(&l).into_iter().skip(2).collect())).ok_or((
            NO_CREDENTIAL,
            "no agent is installed for this account: use the install command from the hub's dashboard, which names the hub".to_string(),
        ))?;
        p.hub = p.args.iter().position(|a| a == "--relay").and_then(|i| p.args.get(i + 1).cloned()).or_else(|| p.args.iter().find_map(|a| a.strip_prefix("--relay=").map(String::from)));
    }
    let theirs = p.from.join(".it-ai");
    if !theirs.join("sleep_prior").exists() {
        crate::persistence::keep_awake_on_ac();
    }
    println!("Installing the IT-AI service…");
    let mut u = Undo::default();
    if let Err(e) = install(&mut u, &p, port) {
        u.undo();
        return Err(e);
    }
    if p.hub.is_some() {
        println!("Started. Waiting for the hub to hear from it (2 minutes at most)…");
        let (mark, until) = (system_home().join(".it-ai").join(MARK), Instant::now() + TRIAL);
        while mark.exists() {
            if Instant::now() > until {
                u.undo();
                return Err((NOT_HEARD, "the service started but the hub did not hear from it, so everything is as it was".into()));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    drop_autostarts();
    stop_others();
    if theirs != system_home().join(".it-ai") && plain(&theirs) {
        // One copy of the credential: the account it came from has no more use for it.
        for n in STATE {
            let _ = std::fs::remove_file(theirs.join(n));
        }
    }
    u.keep();
    Ok(())
}

pub fn main(args: Vec<String>, from: Option<String>, hub: Option<String>, token: Option<String>, lan: bool, port: u16) -> i32 {
    match go(args, from, hub, token.filter(|t| !t.is_empty()), lan, port) {
        Ok(()) => {
            println!("Done. The IT-AI service runs now and starts with Windows, before anyone signs in. You can close this window.");
            0
        }
        Err((code, e)) => {
            println!("{FAILED}{e}");
            code
        }
    }
}

/// The hub answered: if this is a new service, that ends its trial.
pub fn hub_answered() {
    static SAID: AtomicBool = AtomicBool::new(false);
    if super::running() && !SAID.swap(true, Ordering::Relaxed) {
        let _ = std::fs::remove_file(system_home().join(".it-ai").join(MARK));
    }
}

/// `--uninstall`, or the dashboard's dissolve (then this may be the service itself).
pub fn uninstall() {
    if !scm::exists() {
        return;
    }
    if !super::running() {
        let _ = scm::stop();
    }
    if let Err(e) = scm::delete() {
        eprintln!("the IT-AI service was not removed: {e}");
    }
}
