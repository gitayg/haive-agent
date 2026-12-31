// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The person at the screen, and the agent's helpers in their session: a service has no desktop of
//! its own. A helper is this program again, with that person's token without administrator rights.
use crate::extrascreen::common::{Ask, Screen};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Mutex;
use std::time::Duration;
use windows_sys::Win32::System::RemoteDesktop::{WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW};

pub const HELPER: &str = "--extra-screen-helper";

pub struct Desk {
    session: u32,
}

/// The program a helper is started from. A service's own file can be in a folder the person can't
/// read; then a copy in Program Files, where only administrators can change it.
fn program() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg(test)]
    let exe = exe.parent().and_then(|p| p.parent()).map(|p| p.join("it-ai.exe")).ok_or(format!("{}", exe.display()))?;
    if !crate::winsession::is_session0() || exe.starts_with(crate::winservice::program_files()) {
        return Ok(exe);
    }
    let dir = copies();
    let copy = dir.join(format!("it-ai-screen-{}.exe", env!("CARGO_PKG_VERSION")));
    let what = |p: &PathBuf| std::fs::metadata(p).ok().map(|m| (m.len(), m.modified().ok()));
    if what(&copy).is_none() || what(&copy) != what(&exe) {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        // Those of earlier versions.
        for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let _ = std::fs::remove_file(f.path());
        }
        std::fs::copy(&exe, &copy).map_err(|e| format!("{}: {e}", copy.display()))?;
    }
    Ok(copy)
}

pub(super) fn copies() -> PathBuf {
    crate::winservice::program_files().join("IT-AI").join("extra-screen")
}

/// A helper with a pipe in and a pipe out.
pub(super) fn start(args: &str) -> Result<(crate::runas::Proc, File, File), String> {
    let e = |e: std::io::Error| e.to_string();
    let exe = program()?;
    let (inner, input) = std::io::pipe().map_err(e)?;
    let (output, outer) = std::io::pipe().map_err(e)?;
    let (inner, outer) = (File::from(OwnedHandle::from(inner)), File::from(OwnedHandle::from(outer)));
    let p = crate::runas::at_the_screen(&exe, args, inner, outer)?;
    Ok((p, OwnedHandle::from(input).into(), OwnedHandle::from(output).into()))
}

/// The helper that answers about the monitor. It stays while the monitor is in a mode it set: that
/// mode is its own, so Windows takes it back when it ends, also when the agent was killed.
struct Holder {
    session: u32,
    proc: crate::runas::Proc,
    input: Option<File>,
    answers: Receiver<String>,
}

impl Holder {
    fn new(session: u32) -> Result<Holder, String> {
        let (proc, input, output) = start(HELPER)?;
        let (tx, answers) = channel();
        std::thread::spawn(move || {
            for l in BufReader::new(output).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Ok(Holder { session, proc, input: Some(input), answers })
    }

    fn ask(&mut self, ask: &Ask) -> Option<serde_json::Value> {
        let line = serde_json::to_string(ask).ok()? + "\n";
        self.input.as_mut()?.write_all(line.as_bytes()).ok()?;
        serde_json::from_str(&self.answers.recv_timeout(Duration::from_secs(12)).ok()?).ok()
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        // The end of its input: it puts the monitor back and ends.
        self.input = None;
        if self.proc.code(3000).is_none() {
            self.proc.kill();
        }
    }
}

static HOLDER: Mutex<Option<Holder>> = Mutex::new(None);

/// Whatever mode a helper still holds goes back.
pub(super) fn let_go() {
    HOLDER.lock().unwrap().take();
}

impl Desk {
    /// The person signed in at the computer itself: not one who is there by Remote Desktop only.
    pub fn find() -> Option<Desk> {
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        (session != u32::MAX && crate::runas::someone_in(session)).then_some(Desk { session })
    }

    pub fn has_display(&self) -> bool {
        true
    }

    /// The main monitor's modes, or a change of them, through the helper.
    pub fn display(&self, ask: &Ask) -> Result<Screen, String> {
        const SILENT: &str = "the desktop did not answer about its monitor";
        let mut h = HOLDER.lock().unwrap();
        let had = h.take().filter(|x| x.session == self.session && x.proc.code(0).is_none());
        let mut x = match had {
            Some(x) => x,
            None => Holder::new(self.session)?,
        };
        let v = x.ask(ask).ok_or(SILENT)?;
        if v["held"] == true {
            *h = Some(x);
        }
        match v["error"].as_str() {
            Some(e) => Err(e.to_string()),
            None => serde_json::from_value(v["screen"].clone()).map_err(|_| SILENT.into()),
        }
    }

    /// Whether the lock screen is on.
    pub fn locked(&self) -> bool {
        const LOCK: i32 = 0; // WTS_SESSIONSTATE_LOCK
        unsafe {
            let (mut p, mut n) = (std::ptr::null_mut(), 0);
            if WTSQuerySessionInformationW(std::ptr::null_mut(), self.session, WTSSessionInfoEx, &mut p, &mut n) == 0 || p.is_null() {
                return false;
            }
            let i = p as *const WTSINFOEXW;
            let locked = n as usize >= std::mem::size_of::<WTSINFOEXW>() && (*i).Level == 1 && (*i).Data.WTSInfoExLevel1.SessionFlags == LOCK;
            WTSFreeMemory(p.cast());
            locked
        }
    }
}
