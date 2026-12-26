// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The few Service Control Manager calls the agent needs.
use std::io::{Error, Result};
use std::os::windows::ffi::OsStrExt;
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Services::*;

pub const NAME: &str = "IT-AI";
const DISPLAY: &str = "IT-AI agent";
const ABOUT: &str = "Connects this computer to its IT-AI hub, also when nobody is signed in.";
const NOT_ACTIVE: i32 = 1062;
const ALREADY_RUNNING: i32 = 1056;
const DELETE: u32 = 0x0001_0000;

pub fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn check(ok: i32) -> Result<()> {
    if ok == 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

fn manager(access: u32) -> Result<Handle> {
    let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if h.is_null() { Err(Error::last_os_error()) } else { Ok(Handle(h)) }
}

fn service(access: u32) -> Result<Handle> {
    let m = manager(SC_MANAGER_CONNECT)?;
    let h = unsafe { OpenServiceW(m.0, wide(NAME).as_ptr(), access) };
    if h.is_null() { Err(Error::last_os_error()) } else { Ok(Handle(h)) }
}

pub fn exists() -> bool {
    service(SERVICE_QUERY_STATUS).is_ok()
}

fn state(s: &Handle) -> Result<u32> {
    let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    check(unsafe { QueryServiceStatus(s.0, &mut st) })?;
    Ok(st.dwCurrentState)
}

pub fn is_running() -> bool {
    service(SERVICE_QUERY_STATUS).and_then(|s| state(&s)).is_ok_and(|s| s == SERVICE_RUNNING)
}

/// Whether it is set to start by itself; someone may have changed that in Windows.
pub fn starts_with_windows() -> bool {
    let Ok(s) = service(SERVICE_QUERY_CONFIG) else { return false };
    let mut buf = vec![0u64; 1024];
    let mut need = 0;
    unsafe {
        QueryServiceConfigW(s.0, buf.as_mut_ptr().cast(), 8192, &mut need) != 0
            && (*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW)).dwStartType == SERVICE_AUTO_START
    }
}

/// The command line the service has now, None when there is no service.
pub fn line() -> Option<String> {
    let s = service(SERVICE_QUERY_CONFIG).ok()?;
    let mut buf = vec![0u64; 1024]; // 8 KB, the most this call ever returns; aligned for the struct
    let mut need = 0;
    if unsafe { QueryServiceConfigW(s.0, buf.as_mut_ptr().cast(), 8192, &mut need) } == 0 {
        return None;
    }
    unsafe {
        let p = (*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW)).lpBinaryPathName;
        let n = (0..).take_while(|&i| *p.add(i) != 0).count();
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)))
    }
}

/// Create the service with this command line, or give the one that is there this command line.
pub fn put(line: &str) -> Result<()> {
    let (l, name, display) = (wide(line), wide(NAME), wide(DISPLAY));
    let deps: Vec<u16> = "Tcpip\0Dnscache\0\0".encode_utf16().collect();
    let null = std::ptr::null();
    let s = match service(SERVICE_ALL_ACCESS) {
        Ok(s) => {
            check(unsafe {
                ChangeServiceConfigW(s.0, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, l.as_ptr(), null, std::ptr::null_mut(), deps.as_ptr(), wide("LocalSystem").as_ptr(), null, display.as_ptr())
            })?;
            s
        }
        Err(_) => {
            let m = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
            // No account: LocalSystem.
            let h = unsafe {
                CreateServiceW(m.0, name.as_ptr(), display.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, l.as_ptr(), null, std::ptr::null_mut(), deps.as_ptr(), null, null)
            };
            if h.is_null() {
                return Err(Error::last_os_error());
            }
            Handle(h)
        }
    };
    let mut about = wide(ABOUT);
    let d = SERVICE_DESCRIPTIONW { lpDescription: about.as_mut_ptr() };
    let _ = unsafe { ChangeServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, (&raw const d).cast()) };
    // A crash, and every update: the agent replaces its file and exits, and this starts the new one.
    let mut a = [2_000, 5_000, 30_000].map(|ms| SC_ACTION { Type: SC_ACTION_RESTART, Delay: ms });
    let f = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 3600, lpRebootMsg: std::ptr::null_mut(), lpCommand: std::ptr::null_mut(), cActions: a.len() as u32, lpsaActions: a.as_mut_ptr() };
    check(unsafe { ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const f).cast()) })
}

pub fn start() -> Result<()> {
    let s = service(SERVICE_START)?;
    match check(unsafe { StartServiceW(s.0, 0, std::ptr::null()) }) {
        Err(e) if e.raw_os_error() == Some(ALREADY_RUNNING) => Ok(()),
        r => r,
    }
}

/// Stop it and wait until it has.
pub fn stop() -> Result<()> {
    let s = service(SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    match check(unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut st) }) {
        Err(e) if e.raw_os_error() == Some(NOT_ACTIVE) => return Ok(()),
        r => r?,
    }
    let until = Instant::now() + Duration::from_secs(20);
    while state(&s)? != SERVICE_STOPPED {
        if Instant::now() > until {
            return Err(Error::other("the service did not stop"));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // It says so a moment before its process ends and lets go of its files.
    std::thread::sleep(Duration::from_millis(700));
    Ok(())
}

pub fn delete() -> Result<()> {
    let s = service(DELETE)?;
    check(unsafe { DeleteService(s.0) })
}
