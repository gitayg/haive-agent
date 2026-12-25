// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! `GET /boot-service`: whether this agent is the service, or could become it.
//! `POST /boot-service`: run `--install` for it. An agent that is an administrator starts it; for
//! any other, Windows asks for consent on the device's screen, as for every program.
use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde_json::{json, Value};

use super::setup::{is_admin, FAILED, NOT_ADMIN, NOT_HEARD, NO_CREDENTIAL};
use super::{running, scm::wide};

static BUSY: AtomicBool = AtomicBool::new(false);
static LAST_FAILURE: Mutex<Option<(u64, String)>> = Mutex::new(None);

/// For the hello. `admin`: no one is needed at the device.
pub fn report() -> Value {
    let f = LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    json!({"service": running(), "admin": is_admin(), "busy": BUSY.load(Ordering::Relaxed), "failed": f.map(|(at, e)| json!({"at": at, "error": e}))})
}

pub fn get_ep() -> (Value, u16) {
    let mut v = report();
    v["ok"] = json!(true);
    (v, 200)
}

pub fn post_ep() -> (Value, u16) {
    let no = |e: &str| (json!({"ok": false, "error": e}), 409);
    if running() {
        return no("this agent already is the Windows service");
    }
    if crate::gov::strict() {
        return no("this device is under strict governance: turn that off for it first");
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return no("this is already being done on this device");
    }
    *LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let admin = is_admin();
    std::thread::spawn(move || {
        // An update would replace this process halfway.
        let slot = crate::updatelock::try_begin();
        let r = match &slot {
            None => Err("the agent is updating; try again in a minute".to_string()),
            Some(_) => attempt(admin),
        };
        match r {
            // Setup ended this process too, unless it could not.
            Ok(()) => {
                println!("service: the Windows service has taken over; this agent exits");
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("service: {e}");
                let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                *LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = Some((at, e));
                BUSY.store(false, Ordering::SeqCst);
            }
        }
    });
    (json!({"ok": true, "state": if admin { "starting" } else { "consent" }}), 200)
}

fn attempt(admin: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot tell which program this is: {e}"))?;
    let mut args = vec!["--install".to_string(), "--install-from".into(), crate::persistence::home()];
    args.extend(crate::persist_args());
    if admin {
        // Not a member of this process's job, if it is in one: it outlives this process.
        let run = |flags: u32| {
            std::process::Command::new(&exe).args(&args).env_remove(crate::relaycred::ENV_TOKEN).creation_flags(flags).stdin(std::process::Stdio::null()).output()
        };
        let o = run(0x0800_0000 | 0x0100_0000).or_else(|_| run(0x0800_0000)).map_err(|e| format!("could not start the setup: {e}"))?;
        if o.status.success() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        return Err(text.lines().find_map(|l| l.strip_prefix(FAILED)).map(String::from).unwrap_or_else(|| in_words(o.status.code().unwrap_or(1))));
    }
    match consent(&exe.to_string_lossy(), &args.iter().map(|a| super::quote(a)).collect::<Vec<_>>().join(" "))? {
        0 => Ok(()),
        c => Err(in_words(c)),
    }
}

fn in_words(code: i32) -> String {
    match code {
        NOT_ADMIN => "the account that said yes is not an administrator".into(),
        NO_CREDENTIAL => "this agent does not hold its own credential yet; try again once it has been connected for a minute".into(),
        NOT_HEARD => "the service started but the hub did not hear from it, so everything is as it was".into(),
        c => format!("the setup stopped before it finished (code {c}); everything is as it was"),
    }
}

/// Start `exe` as administrator, which makes Windows ask on the device's screen. Its exit code.
fn consent(exe: &str, args: &str) -> Result<i32, String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    let (verb, file, params) = (wide("runas"), wide(exe), wide(args));
    unsafe {
        let mut i: SHELLEXECUTEINFOW = std::mem::zeroed();
        i.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        i.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        i.lpVerb = verb.as_ptr();
        i.lpFile = file.as_ptr();
        i.lpParameters = params.as_ptr();
        if ShellExecuteExW(&mut i) == 0 {
            let e = std::io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(1223) { "nobody said yes to Windows' question on the device's screen".into() } else { format!("Windows did not ask for consent: {e}") });
        }
        if i.hProcess.is_null() {
            return Err("Windows did not start the setup".into());
        }
        WaitForSingleObject(i.hProcess, 240_000);
        let mut c = 1u32;
        GetExitCodeProcess(i.hProcess, &mut c);
        CloseHandle(i.hProcess);
        Ok(c as i32)
    }
}
