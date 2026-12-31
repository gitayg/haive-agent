// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::Security::AppLocker::{SaferCloseLevel, SaferComputeTokenFromLevel, SaferCreateLevel, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, SAFER_SCOPEID_USER};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, DuplicateTokenEx, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, SecurityIdentification, TokenImpersonation, WinBuiltinAdministratorsSid, LookupAccountSidW, SetTokenInformation, TokenElevation, TokenIntegrityLevel, TokenUser, WinMediumLabelSid, SAFER_LEVEL_HANDLE, SID_AND_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTS_SESSION_INFOW};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcessToken, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

const SE_GROUP_INTEGRITY: u32 = 0x20;
/// The integrity level of an ordinary program.
const MEDIUM: u32 = 0x2000;

struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn os_err(what: &str) -> String {
    format!("{what} [err {}]", unsafe { GetLastError() })
}

/// This process's own token.
fn own() -> Result<Token, String> {
    let mut t: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &mut t) } == 0 {
        return Err(os_err("could not read this agent's own rights"));
    }
    Ok(Token(t))
}

/// The person signed in: at the computer, else over Remote Desktop.
fn signed_in() -> Result<Token, String> {
    let of = |s: u32| {
        let mut t: HANDLE = null_mut();
        (unsafe { WTSQueryUserToken(s, &mut t) } != 0 && !t.is_null()).then_some(Token(t))
    };
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if let Some(t) = (console != u32::MAX).then(|| of(console)).flatten() {
        return Ok(t);
    }
    let (mut list, mut n): (*mut WTS_SESSION_INFOW, u32) = (null_mut(), 0);
    if unsafe { WTSEnumerateSessionsW(null_mut(), 0, 1, &mut list, &mut n) } != 0 && !list.is_null() {
        let active: Vec<u32> = unsafe { std::slice::from_raw_parts(list, n as usize) }.iter().filter(|s| s.State == WTSActive).map(|s| s.SessionId).collect();
        unsafe { WTSFreeMemory(list.cast()) };
        if let Some(t) = active.into_iter().find_map(of) {
            return Ok(t);
        }
    }
    Err("nobody is signed in to Windows on this device, so there is no regular user to run it as".into())
}

fn elevated(t: &Token) -> bool {
    let (mut e, mut n) = (TOKEN_ELEVATION { TokenIsElevated: 1 }, 0);
    let ok = unsafe { GetTokenInformation(t.0, TokenElevation, (&raw mut e).cast(), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut n) };
    // Not knowing counts as elevated.
    ok == 0 || e.TokenIsElevated != 0
}

/// Whether `t` has an administrator's rights: a member of Administrators for more than denials, or
/// above the ordinary integrity level. (Windows goes on calling a lowered token "elevated".) Not
/// knowing counts as yes.
fn administrator(t: &Token) -> bool {
    let mut copy: HANDLE = null_mut();
    if unsafe { DuplicateTokenEx(t.0, TOKEN_QUERY, null(), SecurityIdentification, TokenImpersonation, &mut copy) } == 0 {
        return true;
    }
    let copy = Token(copy);
    let mut sid = [0u64; 9];
    let mut n = std::mem::size_of_val(&sid) as u32;
    let mut member = 1;
    let mut label = [0u64; 16];
    unsafe {
        if CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), sid.as_mut_ptr().cast(), &mut n) == 0 || CheckTokenMembership(copy.0, sid.as_mut_ptr().cast(), &mut member) == 0 || member != 0 {
            return true;
        }
        if GetTokenInformation(t.0, TokenIntegrityLevel, label.as_mut_ptr().cast(), std::mem::size_of_val(&label) as u32, &mut n) == 0 {
            return true;
        }
        let l = (*(label.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid;
        let last = *GetSidSubAuthorityCount(l) as u32 - 1;
        *GetSidSubAuthority(l, last) > MEDIUM
    }
}

/// `t` without its administrator rights: the Administrators group only denies, the privileges
/// are gone, and the integrity level is that of an ordinary program.
fn lowered(t: &Token) -> Result<Token, String> {
    let mut level: SAFER_LEVEL_HANDLE = null_mut();
    if unsafe { SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &mut level, null()) } == 0 {
        return Err(os_err("could not take the administrator rights away"));
    }
    let mut out: HANDLE = null_mut();
    let ok = unsafe { SaferComputeTokenFromLevel(level, t.0, &mut out, 0, null_mut()) };
    let e = os_err("could not take the administrator rights away");
    unsafe { SaferCloseLevel(level) };
    if ok == 0 || out.is_null() {
        return Err(e);
    }
    let out = Token(out);
    let mut sid = [0u64; 9]; // SECURITY_MAX_SID_SIZE is 68 bytes
    let mut n = std::mem::size_of_val(&sid) as u32;
    unsafe {
        if CreateWellKnownSid(WinMediumLabelSid, null_mut(), sid.as_mut_ptr().cast(), &mut n) == 0 {
            return Err(os_err("could not lower the integrity level"));
        }
        let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: sid.as_mut_ptr().cast(), Attributes: SE_GROUP_INTEGRITY } };
        if SetTokenInformation(out.0, TokenIntegrityLevel, (&raw const label).cast(), std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + n) == 0 {
            return Err(os_err("could not lower the integrity level"));
        }
    }
    if administrator(&out) {
        return Err("the administrator rights could not be taken away".into());
    }
    Ok(out)
}

fn name(t: &Token) -> String {
    let mut buf = [0u64; 32];
    let mut n = 0;
    unsafe {
        if GetTokenInformation(t.0, TokenUser, buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf) as u32, &mut n) == 0 {
            return "the signed-in user".into();
        }
        let u = &*(buf.as_ptr() as *const TOKEN_USER);
        let (mut nm, mut dom) = ([0u16; 256], [0u16; 256]);
        let (mut a, mut b, mut kind) = (256, 256, 0);
        if LookupAccountSidW(null(), u.User.Sid, nm.as_mut_ptr(), &mut a, dom.as_mut_ptr(), &mut b, &mut kind) == 0 {
            return "the signed-in user".into();
        }
        String::from_utf16_lossy(&nm[..a as usize])
    }
}

/// Whose rights to use; None = this process's own, which are a regular user's already.
fn token() -> Result<(Option<Token>, String), String> {
    if crate::winsession::is_session0() {
        let t = signed_in()?;
        let who = name(&t);
        return Ok((Some(if elevated(&t) || administrator(&t) { lowered(&t)? } else { t }), who));
    }
    let t = own()?;
    let who = name(&t);
    Ok((if elevated(&t) || administrator(&t) { Some(lowered(&t)?) } else { None }, who))
}

pub(super) fn who() -> Result<String, String> {
    if crate::winsession::is_session0() { signed_in() } else { own() }.map(|t| name(&t))
}

pub(crate) struct Proc {
    pid: u32,
    handle: isize,
}

impl Proc {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }
    /// Its exit code, when it ends within `ms`.
    #[cfg(feature = "screen")]
    pub(crate) fn code(&self, ms: u32) -> Option<i32> {
        let mut code = u32::MAX;
        unsafe { WaitForSingleObject(self.handle as HANDLE, ms) == 0 && GetExitCodeProcess(self.handle as HANDLE, &mut code) != 0 }.then_some(code as i32)
    }
    #[cfg(feature = "screen")]
    pub(crate) fn kill(&self) {
        unsafe { TerminateProcess(self.handle as HANDLE, 1) };
    }
    pub(crate) fn wait(&mut self) -> i32 {
        let mut code: u32 = u32::MAX;
        unsafe {
            WaitForSingleObject(self.handle as HANDLE, INFINITE);
            GetExitCodeProcess(self.handle as HANDLE, &mut code);
        }
        code as i32
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.handle as HANDLE) };
    }
}

fn profile(t: &Token) -> Option<String> {
    let mut b = [0u16; 1024];
    let mut n = b.len() as u32;
    let ok = unsafe { GetUserProfileDirectoryW(t.0, b.as_mut_ptr(), &mut n) } != 0;
    let s = String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(0)]);
    (ok && std::path::Path::new(&s).is_dir()).then_some(s)
}

pub(super) fn spawn(cmd: &str, cwd: Option<&str>, out: File, err: File) -> Result<(Proc, String), String> {
    let (tok, who) = token()?;
    let nul = File::open("NUL").map_err(|e| e.to_string())?;
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let shell = format!("{sys}\\System32\\cmd.exe");
    let line = format!("cmd /S /C \"{}\"", crate::wingetflags::noninteractive(cmd));
    launch(tok, who, &shell, &line, cwd, nul, out, err)
}

/// Someone is signed in there; for an agent that is no service: it is this agent's own session.
#[cfg(feature = "screen")]
pub(crate) fn someone_in(session: u32) -> bool {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    if !crate::winsession::is_session0() {
        let mut own = u32::MAX;
        return unsafe { ProcessIdToSessionId(std::process::id(), &mut own) } != 0 && own == session;
    }
    let mut t: HANDLE = null_mut();
    unsafe { WTSQueryUserToken(session, &mut t) != 0 && !t.is_null() && { CloseHandle(t); true } }
}

/// `exe`, this agent's own program, as the person at the computer's screen (not one signed in over
/// Remote Desktop) and without administrator rights.
#[cfg(feature = "screen")]
pub(crate) fn at_the_screen(exe: &std::path::Path, args: &str, input: File, out: File) -> Result<Proc, String> {
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX || !someone_in(session) {
        return Err("nobody is signed in at the screen".into());
    }
    let (tok, who) = token()?;
    let nul = std::fs::OpenOptions::new().write(true).open("NUL").map_err(|e| e.to_string())?;
    launch(tok, who, &exe.display().to_string(), &format!("\"{}\" {args}", exe.display()), None, input, out, nul).map(|(p, _)| p)
}

/// This agent's own account, as S-1-….
#[cfg(feature = "screen")]
pub(crate) fn own_sid() -> Result<String, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let t = own()?;
    let mut buf = [0u64; 32];
    let mut n = 0;
    unsafe {
        let mut s = null_mut();
        if GetTokenInformation(t.0, TokenUser, buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf) as u32, &mut n) == 0 || ConvertSidToStringSidW((*(buf.as_ptr() as *const TOKEN_USER)).User.Sid, &mut s) == 0 {
            return Err(os_err("could not read this agent's own account"));
        }
        let len = (0..).take_while(|i| *s.add(*i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(s, len));
        LocalFree(s.cast());
        Ok(sid)
    }
}

#[allow(clippy::too_many_arguments)]
fn launch(tok: Option<Token>, who: String, exe: &str, line: &str, cwd: Option<&str>, nul: File, out: File, err: File) -> Result<(Proc, String), String> {
    let handles: [HANDLE; 3] = [nul.as_raw_handle().cast(), out.as_raw_handle().cast(), err.as_raw_handle().cast()];
    for h in handles {
        if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(os_err("could not pass the output on"));
        }
    }
    let shell = wide(exe);
    let mut line = wide(line);
    let dir = cwd.map(String::from).or_else(|| profile(tok.as_ref()?)).or_else(|| tok.is_none().then(|| std::env::var("USERPROFILE").ok()).flatten()).unwrap_or_else(|| "C:\\".into());
    let dir = wide(dir);
    let mut desktop = wide("winsta0\\default");

    // Only these three handles reach the program, nothing else this agent has open.
    let mut size = 0usize;
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
    let mut attrs = vec![0u64; size.div_ceil(8)];
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    (si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError) = (handles[0], handles[1], handles[2]);
    si.lpAttributeList = attrs.as_mut_ptr().cast();
    if crate::winsession::is_session0() {
        si.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    }
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | EXTENDED_STARTUPINFO_PRESENT;
    unsafe {
        if InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &mut size) == 0 {
            return Err(os_err("could not prepare the program"));
        }
        let set = UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, handles.as_ptr().cast(), std::mem::size_of_val(&handles), null_mut(), null());
        let r = if set == 0 {
            Err(os_err("could not prepare the program"))
        } else if let Some(t) = &tok {
            let mut env = null_mut();
            if CreateEnvironmentBlock(&mut env, t.0, 0) == 0 {
                Err(os_err(&format!("could not read {who}'s environment")))
            } else {
                let ok = CreateProcessAsUserW(t.0, shell.as_ptr(), line.as_mut_ptr(), null(), null(), 1, flags | CREATE_UNICODE_ENVIRONMENT, env, dir.as_ptr(), &si.StartupInfo, &mut pi);
                let e = os_err(&format!("could not start it as {who}"));
                DestroyEnvironmentBlock(env);
                if ok == 0 { Err(e) } else { Ok(()) }
            }
        } else if CreateProcessW(shell.as_ptr(), line.as_mut_ptr(), null(), null(), 1, flags, null(), dir.as_ptr(), &si.StartupInfo, &mut pi) == 0 {
            Err(os_err(&format!("could not start it as {who}")))
        } else {
            Ok(())
        };
        DeleteProcThreadAttributeList(si.lpAttributeList);
        r?;
        CloseHandle(pi.hThread);
    }
    Ok((Proc { pid: pi.dwProcessId, handle: pi.hProcess as isize }, who))
}

pub(super) fn kill_tree(pid: u32) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("taskkill").args(["/T", "/F", "/PID", &pid.to_string()]).creation_flags(CREATE_NO_WINDOW).output();
}
