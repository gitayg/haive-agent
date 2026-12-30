// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};

/// The limited account of a computer nobody is signed in to.
#[cfg(target_os = "linux")]
pub(super) const LIMITED: &str = "it-ai-user";

#[derive(Clone, Debug)]
pub(super) struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

fn passwd(call: impl Fn(*mut libc::passwd, *mut libc::c_char, usize, *mut *mut libc::passwd) -> i32) -> Option<Account> {
    let mut buf = vec![0 as libc::c_char; 65536];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    if call(&mut pw, buf.as_mut_ptr(), buf.len(), &mut out) != 0 || out.is_null() {
        return None;
    }
    let s = |p: *const libc::c_char| if p.is_null() { String::new() } else { unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned() };
    Some(Account { name: s(pw.pw_name), uid: pw.pw_uid, gid: pw.pw_gid, home: s(pw.pw_dir) })
}

fn by_uid(uid: u32) -> Option<Account> {
    passwd(|p, b, n, o| unsafe { libc::getpwuid_r(uid, p, b, n, o) })
}

#[cfg(target_os = "linux")]
fn by_name(name: &str) -> Option<Account> {
    let c = CString::new(name).ok()?;
    passwd(|p, b, n, o| unsafe { libc::getpwnam_r(c.as_ptr(), p, b, n, o) })
}

/// The first person with a session on the screen, from `loginctl list-sessions`: not the sign-in
/// screen's own account.
#[cfg(target_os = "linux")]
pub(super) fn at_the_screen(sessions: &str) -> Option<u32> {
    sessions
        .lines()
        .filter(|l| l.split_whitespace().any(|c| c == "seat0"))
        .filter_map(|l| l.split_whitespace().nth(1)?.parse::<u32>().ok())
        .find(|u| (1000..60000).contains(u) || *u > 65535)
}

#[cfg(target_os = "linux")]
fn signed_in() -> Option<u32> {
    let o = Command::new("loginctl").args(["list-sessions", "--no-legend"]).stdin(Stdio::null()).output().ok()?;
    at_the_screen(&String::from_utf8_lossy(&o.stdout))
}

#[cfg(target_os = "macos")]
fn signed_in() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/dev/console").ok().map(|m| m.uid()).filter(|u| *u >= 501)
}

#[cfg(target_os = "linux")]
fn limited(make: bool) -> Result<Account, String> {
    if let Some(a) = by_name(LIMITED) {
        return Ok(a);
    }
    if !make {
        return Ok(Account { name: LIMITED.into(), uid: 1, gid: 1, home: String::new() });
    }
    let o = Command::new("useradd")
        .args(["--system", "--user-group", "--create-home", "--home-dir", "/var/lib/it-ai-user", "--shell", "/usr/sbin/nologin", "--comment", "IT-AI commands without administrator rights", LIMITED])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("nobody is signed in on this device, and the limited account {LIMITED} could not be made: useradd: {e}"))?;
    by_name(LIMITED).ok_or_else(|| format!("nobody is signed in on this device, and the limited account {LIMITED} could not be made: {}", String::from_utf8_lossy(&o.stderr).trim()))
}

/// Who a command runs as; the bool = this process has to change to it.
fn account(make: bool) -> Result<(Account, bool), String> {
    let me = unsafe { libc::geteuid() };
    if me != 0 {
        let a = by_uid(me).unwrap_or(Account { name: format!("uid {me}"), uid: me, gid: unsafe { libc::getegid() }, home: std::env::var("HOME").unwrap_or_default() });
        return Ok((a, false));
    }
    let a = match signed_in().and_then(by_uid) {
        Some(a) => a,
        #[cfg(target_os = "linux")]
        None => limited(make)?,
        #[cfg(not(target_os = "linux"))]
        None => {
            let _ = make;
            return Err("nobody is signed in on this device, so there is no regular user to run it as".into());
        }
    };
    if a.uid == 0 || a.gid == 0 {
        return Err(format!("the account {} is an administrator or in root's group", a.name));
    }
    Ok((a, true))
}

#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "screen")))]
/// The person at the screen, for the assistant's icon (assist.rs): never root's own desktop, and
/// for an agent that is not root, only its own account's.
pub(crate) fn at_the_desktop() -> Option<crate::assist::Person> {
    let me = unsafe { libc::geteuid() };
    #[cfg(target_os = "linux")]
    if me != 0 && ["WAYLAND_DISPLAY", "DISPLAY"].iter().any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty())) {
        return by_uid(me).map(|a| person(a, false));
    }
    let uid = signed_in().filter(|u| me == 0 || *u == me)?;
    by_uid(uid).filter(|a| a.uid != 0).map(|a| person(a, me == 0))
}

#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "screen")))]
fn person(a: Account, change: bool) -> crate::assist::Person {
    crate::assist::Person { name: a.name, uid: a.uid, gid: a.gid, home: a.home, change }
}

pub(super) fn who() -> Result<String, String> {
    account(false).map(|(a, _)| a.name)
}

pub(crate) struct Proc(Child);

impl Proc {
    pub(crate) fn pid(&self) -> u32 {
        self.0.id()
    }
    pub(crate) fn wait(&mut self) -> i32 {
        self.0.wait().map(|s| s.code().or_else(|| s.signal().map(|g| 128 + g)).unwrap_or(-1)).unwrap_or(-1)
    }
}

pub(super) fn spawn(cmd: &str, cwd: Option<&str>, out: File, err: File) -> Result<(Proc, String), String> {
    let (a, change) = account(true)?;
    start(cmd, cwd, out, err, &a, change).map(|p| (p, a.name))
}

pub(super) fn start(cmd: &str, cwd: Option<&str>, out: File, err: File, a: &Account, change: bool) -> Result<Proc, String> {
    let mut c = Command::new("/bin/sh");
    c.arg("-c").arg(cmd);
    if change {
        // Its own /dev/stdout: a program that opens that by name needs the file to be its own.
        for f in [&out, &err] {
            use std::os::fd::AsRawFd;
            unsafe { libc::fchown(f.as_raw_fd(), a.uid, a.gid) };
        }
        let path = if cfg!(target_os = "macos") { "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" } else { "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin" };
        // Nothing of this agent's own environment. With `uid` set, std also empties the list of
        // extra groups; the folder is entered after the change, so with the account's own rights.
        c.env_clear().envs([("HOME", a.home.as_str()), ("USER", &a.name), ("LOGNAME", &a.name), ("SHELL", "/bin/sh"), ("PATH", path), ("LANG", "C.UTF-8")]);
        c.gid(a.gid).uid(a.uid);
    }
    let home = Some(a.home.as_str()).filter(|h| std::path::Path::new(h).is_dir()).unwrap_or("/");
    c.current_dir(cwd.unwrap_or(home)).stdin(Stdio::null()).stdout(out).stderr(err).process_group(0);
    unsafe {
        c.pre_exec(move || {
            #[cfg(target_os = "linux")]
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The change is checked, not assumed.
            if libc::geteuid() == 0 || libc::getuid() == 0 || (change && (libc::getgroups(0, std::ptr::null_mut()) > MAX_GROUPS || libc::setuid(0) == 0)) {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            Ok(())
        })
    };
    c.spawn().map(Proc).map_err(|e| format!("could not start it as {}: {e}", a.name))
}

/// What `getgroups` counts after the list was emptied: macOS always counts the group itself.
const MAX_GROUPS: i32 = if cfg!(target_os = "macos") { 1 } else { 0 };

pub(super) fn kill_tree(pid: u32) {
    unsafe { libc::killpg(pid as libc::pid_t, libc::SIGKILL) };
}
