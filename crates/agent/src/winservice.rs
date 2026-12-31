// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The Windows service (agent 3.50.0). `--install` used to write a scheduled task that ran at
//! sign-in, so after a restart nothing answered until somebody signed in at the device. It now
//! installs a service of the Service Control Manager: SYSTEM, started with Windows, started again
//! when it stops by itself.
//!
//! - This file: being the service. The SCM starts `it-ai.exe --service-run <agent args>`.
//! - `setup.rs`: `--install`, from an administrator's prompt or `ask`. It copies the program and
//!   the device's identity to where only administrators can change them, starts the service, and
//!   takes it all back unless the hub hears from it.
//! - `ask.rs`: `GET`/`POST /boot-service`, which runs that setup from the dashboard. An agent that
//!   is not an administrator makes Windows ask on the device's own screen; nothing gets around it.

/// First argument of the program when the SCM starts it.
pub const RUN: &str = "--service-run";

#[cfg(windows)]
mod ask;
#[cfg(windows)]
pub mod scm;
#[cfg(windows)]
mod setup;
#[cfg(windows)]
pub use win::*;
#[cfg(windows)]
pub use {ask::{get_ep, post_ep, report}, setup::{hub_answered, is_admin, program_files, main as setup, uninstall}};

/// One argument for a Windows command line, by the rules `CommandLineToArgvW` reads it back with.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn quote(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"', '\n', '\u{b}']) {
        return a.to_string();
    }
    let (mut out, mut slashes) = (String::from("\""), 0);
    for c in a.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        out.push(c);
    }
    out.push_str(&"\\".repeat(slashes));
    out.push('"');
    out
}

/// The service's command line. The program is always quoted: an unquoted path with a space runs
/// `C:\Program.exe` if someone puts one there.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn command_line(program: &str, args: &[String]) -> String {
    let mut l = format!("\"{program}\" {RUN}");
    for a in args {
        l.push(' ');
        l.push_str(&quote(a));
    }
    l
}

/// Whether this build of the agent knows how to be the service: it has the argument in it.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn can_be_service(program: &[u8]) -> bool {
    program.windows(RUN.len()).any(|w| w == RUN.as_bytes())
}

/// An agent's program by its file name: `it-ai.exe`, `it-ai-1234.exe`, not `it-ai-mcp.exe`.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn is_agent_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("it-ai") && n.ends_with(".exe") && !n.starts_with("it-ai-mcp")
}

/// The program and arguments of an autostart command line (`"C:\a b\it-ai.exe" "--relay" …`).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn split_line(l: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted, mut any, mut slashes) = (Vec::new(), String::new(), false, false, 0usize);
    for c in l.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        if c == '"' {
            cur.push_str(&"\\".repeat(slashes / 2));
            if slashes % 2 == 1 {
                cur.push('"');
            } else {
                quoted = !quoted;
                any = true;
            }
            slashes = 0;
            continue;
        }
        cur.push_str(&"\\".repeat(slashes));
        slashes = 0;
        if c.is_whitespace() && !quoted {
            if any || !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
                any = false;
            }
        } else {
            cur.push(c);
        }
    }
    cur.push_str(&"\\".repeat(slashes));
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(windows)]
mod win {
    use std::os::windows::io::IntoRawHandle;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::Services::*;

    use super::scm::wide;

    static RUNNING: AtomicBool = AtomicBool::new(false);
    static STATUS: AtomicIsize = AtomicIsize::new(0);

    /// This process is the service.
    pub fn running() -> bool {
        RUNNING.load(Ordering::Relaxed)
    }

    fn tell(state: u32) {
        let h = STATUS.load(Ordering::Relaxed);
        if h == 0 {
            return;
        }
        let s = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        unsafe { SetServiceStatus(h as _, &s) };
    }

    /// Say this stop is on purpose. Without it, the SCM starts the service again.
    pub fn stopped() {
        tell(SERVICE_STOPPED);
    }

    unsafe extern "system" fn control(code: u32, _: u32, _: *mut std::ffi::c_void, _: *mut std::ffi::c_void) -> u32 {
        match code {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                println!("service: stopped by Windows");
                std::thread::spawn(|| {
                    stopped();
                    std::process::exit(0);
                });
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
        }
    }

    unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
        let name = wide(super::scm::NAME);
        let h = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), std::ptr::null());
        if h.is_null() {
            return;
        }
        STATUS.store(h as isize, Ordering::Relaxed);
        tell(SERVICE_RUNNING);
        // Ends only with the process.
        let _ = std::thread::Builder::new().stack_size(8 << 20).spawn(crate::agent_main).map(|t| t.join());
        std::process::exit(1);
    }

    /// Be the service. Does not return.
    pub fn run() -> ! {
        RUNNING.store(true, Ordering::Relaxed);
        // A machine-wide HOME must not move the service's files to a folder others can write.
        let home = super::setup::system_home();
        std::env::set_var("HOME", &home);
        std::env::set_var("USERPROFILE", &home);
        let log = crate::log_path();
        crate::logfile::cap(&log);
        // A service has no output: println! goes to the file from here on.
        for h in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            if let Ok(f) = crate::logfile::open(&log) {
                unsafe { SetStdHandle(h, f.into_raw_handle() as _) };
            }
        }
        if let Some(d) = winget_dir() {
            let path = std::env::var_os("PATH").unwrap_or_default();
            if let Ok(p) = std::env::join_paths(std::env::split_paths(&path).chain([d])) {
                std::env::set_var("PATH", p);
            }
        }
        let mut name = wide(super::scm::NAME);
        let t = [
            SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
            SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
        ];
        if unsafe { StartServiceCtrlDispatcherW(t.as_ptr()) } == 0 {
            eprintln!("service: {} is for the Service Control Manager to use: {}", super::RUN, std::io::Error::last_os_error());
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    /// `winget` is per user and SYSTEM has none on its PATH; the package's own folder has it.
    fn winget_dir() -> Option<PathBuf> {
        let arch = if cfg!(target_arch = "aarch64") { "_arm64__" } else { "_x64__" };
        let mut l: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(super::setup::program_files().join("WindowsApps"))
            .ok()?
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("Microsoft.DesktopAppInstaller_") && n.contains(arch) && e.path().join("winget.exe").is_file()
            })
            .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
            .collect();
        l.sort();
        l.pop().map(|x| x.1)
    }
}

#[cfg(test)]
mod tests;
