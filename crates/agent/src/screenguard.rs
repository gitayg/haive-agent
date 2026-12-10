// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Monitor mode as a screen saver (agent 3.34.0). While the monitor window is in front, the
//! device's display stays on and does not lock (`Hold`); when someone leaves the window (Esc,
//! the Close button, switching away, closing the browser), the device locks with the OS's own
//! lock screen (`lock`), so getting back to the desktop takes the user's login password (or
//! whatever the OS lock screen accepts: PIN, Touch ID, a smart card). The agent never sees or
//! checks a password.
//!
//! The monitor page also takes a browser screen wake lock (`navigator.wakeLock`), which every
//! current browser maps to the OS's own inhibitor; `Hold` is the agent's own belt beside it.

#[cfg(unix)]
use std::process::Child;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Keeps the display on and the session unlocked while held (`set(true)`). Owned by one
/// thread (the monitor's watchdog), which calls `tick` about once a second; dropping it
/// releases everything.
pub struct Hold {
    on: bool,
    #[cfg(unix)]
    child: Option<Child>,
    #[cfg(target_os = "macos")]
    last_tick: Option<Instant>,
}

impl Default for Hold {
    fn default() -> Self {
        Self::new()
    }
}

impl Hold {
    pub fn new() -> Hold {
        Hold {
            on: false,
            #[cfg(unix)]
            child: None,
            #[cfg(target_os = "macos")]
            last_tick: None,
        }
    }

    #[cfg(test)]
    pub fn held(&self) -> bool {
        self.on
    }

    /// Hold (true) or release (false). Idempotent.
    pub fn set(&mut self, on: bool) {
        if on == self.on {
            return;
        }
        self.on = on;
        #[cfg(windows)]
        win::execution_state(on);
        #[cfg(unix)]
        {
            if on {
                self.child = spawn_inhibitor();
            } else if let Some(c) = self.child.take() {
                stop(c);
            }
        }
        #[cfg(target_os = "macos")]
        {
            self.last_tick = None;
        }
    }

    /// Called about once a second while the watchdog runs.
    pub fn tick(&mut self) {
        #[cfg(unix)]
        if !self.on {
            return;
        }
        // An inhibitor that died (killed, or its desktop service restarted) is started again.
        #[cfg(unix)]
        if self.child.as_mut().is_some_and(|c| !matches!(c.try_wait(), Ok(None))) {
            self.child = spawn_inhibitor();
        }
        // macOS: say the user is active now and then, so the screen saver (which locks when
        // "require password" is set) does not start; the held caffeinate keeps the display on.
        #[cfg(target_os = "macos")]
        if self.last_tick.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
            self.last_tick = Some(Instant::now());
            let _ = Command::new("caffeinate").args(["-u", "-t", "1"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().and_then(|mut c| c.wait());
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.set(false);
    }
}

/// The idle inhibitor process. It is tied to the agent's pid, so it ends with the agent even
/// if the agent is killed.
#[cfg(unix)]
fn spawn_inhibitor() -> Option<Child> {
    let pid = std::process::id().to_string();
    #[cfg(target_os = "macos")]
    let cands: Vec<Vec<String>> = vec![vec!["caffeinate".into(), "-d".into(), "-i".into(), "-w".into(), pid]];
    #[cfg(not(target_os = "macos"))]
    let cands: Vec<Vec<String>> = {
        let wait = |pre: &[&str]| -> Vec<String> { pre.iter().map(|s| s.to_string()).chain(["tail".into(), format!("--pid={pid}"), "-f".into(), "/dev/null".into()]).collect() };
        vec![
            // GNOME: blanking and locking follow gnome-session's inhibitors.
            wait(&["gnome-session-inhibit", "--app-id", "it-ai", "--reason", "IT-AI monitor mode", "--inhibit", "idle"]),
            // Other desktops: logind's idle inhibitor.
            wait(&["systemd-inhibit", "--what=idle", "--who=IT-AI", "--why=monitor mode", "--mode=block"]),
        ]
    };
    for argv in cands {
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        bus_env(&mut cmd);
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        if let Ok(mut c) = cmd.spawn() {
            std::thread::sleep(Duration::from_millis(200));
            if matches!(c.try_wait(), Ok(None)) {
                return Some(c);
            }
        }
    }
    None
}

/// Ends an inhibitor and anything it started (its process group).
#[cfg(unix)]
fn stop(mut c: Child) {
    unsafe {
        libc::kill(-(c.id() as i32), libc::SIGTERM);
    }
    let _ = c.kill();
    let _ = c.wait();
}

/// The session D-Bus for a child, when the agent was started without one in its environment.
#[cfg(unix)]
fn bus_env(cmd: &mut Command) {
    #[cfg(not(target_os = "macos"))]
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        let uid = unsafe { libc::getuid() };
        let path = format!("/run/user/{uid}/bus");
        if std::path::Path::new(&path).exists() {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={path}"));
        }
    }
    #[cfg(target_os = "macos")]
    let _ = cmd;
}

/// Runs `argv` and waits at most `limit`; true when it exited 0.
#[cfg_attr(windows, allow(dead_code))]
fn run(argv: &[&str], limit: Duration) -> bool {
    let mut cmd = Command::new(argv[0]);
    cmd.args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    bus_env(&mut cmd);
    let Ok(mut c) = cmd.spawn() else { return false };
    let end = Instant::now() + limit;
    loop {
        match c.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = c.kill();
                let _ = c.wait();
                return false;
            }
        }
    }
}

/// Locks the signed-in session with the OS's lock screen. Ok names how.
pub fn lock() -> Result<&'static str, String> {
    #[cfg(windows)]
    {
        if win::lock_workstation() {
            return Ok("Windows lock screen");
        }
        Err("Windows refused to lock the session (LockWorkStation)".into())
    }
    #[cfg(target_os = "macos")]
    {
        if mac::sac_lock() {
            return Ok("macOS lock screen");
        }
        // Ctrl+Cmd+Q, which needs the agent to have Accessibility access (it does when it
        // controls the mouse and keyboard).
        if run(&["osascript", "-e", r#"tell application "System Events" to keystroke "q" using {control down, command down}"#], Duration::from_secs(5)) {
            return Ok("macOS lock screen (Ctrl+Cmd+Q)");
        }
        if run(&["pmset", "displaysleepnow"], Duration::from_secs(5)) {
            return Ok("display sleep (locks only when macOS requires the password after sleep)");
        }
        Err("macOS did not lock the screen".into())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(id) = linux::session_id() {
            if run(&["loginctl", "lock-session", &id], Duration::from_secs(5)) {
                return Ok("loginctl lock-session");
            }
        }
        let tries: [(&[&str], &'static str); 4] = [
            (&["gdbus", "call", "--session", "--dest", "org.gnome.ScreenSaver", "--object-path", "/org/gnome/ScreenSaver", "--method", "org.gnome.ScreenSaver.Lock"], "GNOME screen saver"),
            (&["dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.ScreenSaver", "/ScreenSaver", "org.freedesktop.ScreenSaver.Lock"], "freedesktop screen saver"),
            (&["xdg-screensaver", "lock"], "xdg-screensaver"),
            (&["dm-tool", "lock"], "LightDM"),
        ];
        for (argv, how) in tries {
            if run(argv, Duration::from_secs(5)) {
                return Ok(how);
            }
        }
        Err("no way to lock this desktop worked (loginctl, GNOME/freedesktop screen saver, xdg-screensaver, dm-tool)".into())
    }
}

/// Milliseconds since a person last pressed a key or moved/clicked the pointer, when the
/// desktop says: Windows GetLastInputInfo, macOS HIDIdleTime, GNOME's Mutter idle monitor
/// (works on Wayland), else xprintidle on X11. None when nothing answers.
pub fn idle_ms() -> Option<u64> {
    #[cfg(windows)]
    {
        win::idle_ms()
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("ioreg").args(["-c", "IOHIDSystem", "-d", "4"]).stderr(Stdio::null()).output().ok()?;
        parse_hid_idle(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let out = |argv: &[&str]| -> Option<String> {
            let mut cmd = Command::new(argv[0]);
            cmd.args(&argv[1..]).stdin(Stdio::null()).stderr(Stdio::null());
            bus_env(&mut cmd);
            let o = cmd.output().ok()?;
            o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
        };
        if let Some(s) = out(&["gdbus", "call", "--session", "--dest", "org.gnome.Mutter.IdleMonitor", "--object-path", "/org/gnome/Mutter/IdleMonitor/Core", "--method", "org.gnome.Mutter.IdleMonitor.GetIdletime"]) {
            if let Some(ms) = parse_gdbus_u64(&s) {
                return Some(ms);
            }
        }
        if std::env::var_os("DISPLAY").is_some() {
            return out(&["xprintidle"]).and_then(|s| s.trim().parse().ok());
        }
        None
    }
}

/// gdbus's answer `(uint64 1234,)` → 1234.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
pub fn parse_gdbus_u64(s: &str) -> Option<u64> {
    s.trim().trim_start_matches('(').trim_end_matches(')').trim_end_matches(',').trim().strip_prefix("uint64")?.trim().parse().ok()
}

/// ioreg's `"HIDIdleTime" = 1234567890` (nanoseconds) → milliseconds.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_hid_idle(s: &str) -> Option<u64> {
    let line = s.lines().find(|l| l.contains("\"HIDIdleTime\""))?;
    line.split('=').nth(1)?.trim().parse::<u64>().ok().map(|ns| ns / 1_000_000)
}

/// Whether this device has a way to lock its screen, before trying one (for the hub's answer).
pub fn can_lock() -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    {
        true
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux::session_id().is_some() || ["gdbus", "dbus-send", "xdg-screensaver", "dm-tool"].iter().any(|p| linux::on_path(p))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod linux {
    /// The graphical session to lock: this process's own, or the user's display session.
    pub fn session_id() -> Option<String> {
        if let Some(id) = std::env::var("XDG_SESSION_ID").ok().filter(|s| !s.trim().is_empty()) {
            return Some(id);
        }
        let uid = unsafe { libc::getuid() }.to_string();
        let out = std::process::Command::new("loginctl").args(["show-user", &uid, "-p", "Display", "--value"]).stderr(std::process::Stdio::null()).output().ok()?;
        let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (out.status.success() && !id.is_empty()).then_some(id)
    }

    /// On X11: the active window is a dialog (`_NET_WM_WINDOW_TYPE_DIALOG`) or a transient of
    /// another window.
    pub fn x11_dialog_in_front() -> Option<String> {
        let out = |args: &[&str]| std::process::Command::new("xprop").args(args).stderr(std::process::Stdio::null()).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        let root = out(&["-root", "_NET_ACTIVE_WINDOW"])?;
        let id = root.split_whitespace().last()?.trim_end_matches(',').to_string();
        if !id.starts_with("0x") || id == "0x0" {
            return None;
        }
        let w = out(&["-id", &id, "_NET_WM_WINDOW_TYPE", "WM_TRANSIENT_FOR", "WM_NAME"])?;
        let dialog = w.contains("_NET_WM_WINDOW_TYPE_DIALOG") || w.lines().any(|l| l.starts_with("WM_TRANSIENT_FOR") && l.contains("0x"));
        dialog.then(|| {
            let name = w.lines().find(|l| l.starts_with("WM_NAME")).and_then(|l| l.split_once('=')).map(|(_, v)| v.trim().trim_matches('"').to_string()).unwrap_or_default();
            if name.is_empty() { "dialog".to_string() } else { format!("dialog \"{name}\"") }
        })
    }

    pub fn on_path(p: &str) -> bool {
        std::env::var_os("PATH").is_some_and(|path| std::env::split_paths(&path).any(|d| d.join(p).is_file()))
    }
}

#[cfg(target_os = "macos")]
mod mac {
    /// SACLockScreenImmediate in the private login framework: what Ctrl+Cmd+Q calls. Looked up
    /// at run time, so a macOS without it falls through to the next way.
    pub fn sac_lock() -> bool {
        let path = c"/System/Library/PrivateFrameworks/login.framework/Versions/Current/login";
        unsafe {
            let h = libc::dlopen(path.as_ptr(), libc::RTLD_LAZY);
            if h.is_null() {
                return false;
            }
            let f = libc::dlsym(h, c"SACLockScreenImmediate".as_ptr());
            if f.is_null() {
                return false;
            }
            let lock: extern "C" fn() -> i32 = std::mem::transmute(f);
            lock() == 0
        }
    }
}

#[cfg(windows)]
mod win {
    const ES_CONTINUOUS: u32 = 0x8000_0000;
    const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
    const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetThreadExecutionState(es_flags: u32) -> u32;
    }
    #[link(name = "user32")]
    extern "system" {
        fn LockWorkStation() -> i32;
        fn GetLastInputInfo(plii: *mut LastInputInfo) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount() -> u32;
    }
    #[repr(C)]
    struct LastInputInfo {
        cb_size: u32,
        dw_time: u32,
    }

    /// Milliseconds since the last keyboard or mouse input in this session.
    pub fn idle_ms() -> Option<u64> {
        let mut li = LastInputInfo { cb_size: std::mem::size_of::<LastInputInfo>() as u32, dw_time: 0 };
        unsafe {
            if GetLastInputInfo(&mut li) == 0 {
                return None;
            }
            Some(GetTickCount().wrapping_sub(li.dw_time) as u64)
        }
    }

    /// On: the display stays on and the screen saver (and the lock that follows it) does not
    /// start, for as long as the calling thread holds it. Off: back to the agent's own
    /// system-only request (wakelock.rs holds that on its own thread).
    pub fn execution_state(on: bool) {
        let flags = if on { ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED } else { ES_CONTINUOUS };
        unsafe {
            SetThreadExecutionState(flags);
        }
    }

    pub fn lock_workstation() -> bool {
        unsafe { LockWorkStation() != 0 }
    }
}

/// A prompt that has the focus and that the monitor must not count as someone leaving it: an
/// elevation or password prompt, or a dialog. Some(what it is) when one is in front.
///
/// Windows: the secure desktop (UAC, Ctrl+Alt+Del: the agent cannot open the input desktop, or
/// it is not "Default"), consent.exe / CredentialUIBroker.exe, or a dialog window (`#32770`, or
/// a window owned by another). macOS: the front app is SecurityAgent, coreautha or
/// UserNotificationCenter. Linux: a polkit password prompt is open (polkit-agent-helper-1 runs),
/// or on X11 the active window is a dialog.
pub fn prompt_in_front() -> Option<String> {
    #[cfg(windows)]
    {
        winprompt::foreground_prompt()
    }
    #[cfg(target_os = "macos")]
    {
        let front = Command::new("lsappinfo").arg("front").stderr(Stdio::null()).output().ok()?;
        let asn = String::from_utf8_lossy(&front.stdout).trim().to_string();
        if asn.is_empty() {
            return None;
        }
        let info = Command::new("lsappinfo").args(["info", "-only", "name", &asn]).stderr(Stdio::null()).output().ok()?;
        let name = String::from_utf8_lossy(&info.stdout).split('=').nth(1).unwrap_or("").trim().trim_matches('"').to_string();
        mac_prompt_app(&name).then_some(name)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // The helper's name is longer than the 15 characters `pgrep -x` matches, so -f.
        if run(&["pgrep", "-f", "polkit-agent-helper-1"], Duration::from_secs(2)) {
            return Some("password prompt (polkit)".into());
        }
        if std::env::var_os("WAYLAND_DISPLAY").is_none() && std::env::var_os("DISPLAY").is_some() {
            return linux::x11_dialog_in_front();
        }
        None
    }
}

/// macOS apps that are system prompts.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn mac_prompt_app(name: &str) -> bool {
    matches!(name, "SecurityAgent" | "coreautha" | "UserNotificationCenter" | "CoreServicesUIAgent")
}

/// Keeps dialogs above the monitor window while it is on (Windows; nothing to do elsewhere):
/// each new dialog is made topmost, and put back when the monitor closes (`Drop`).
pub struct Prompts {
    #[cfg(windows)]
    raised: Vec<isize>,
    #[cfg(windows)]
    last: Option<Instant>,
}

impl Default for Prompts {
    fn default() -> Self {
        Self::new()
    }
}

impl Prompts {
    pub fn new() -> Prompts {
        Prompts {
            #[cfg(windows)]
            raised: Vec::new(),
            #[cfg(windows)]
            last: None,
        }
    }

    /// Called about once a second; returns the titles of dialogs it has just raised.
    pub fn tick(&mut self) -> Vec<String> {
        #[cfg(windows)]
        {
            if self.last.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                return Vec::new();
            }
            self.last = Some(Instant::now());
            winprompt::raise_new_dialogs(&mut self.raised)
        }
        #[cfg(not(windows))]
        Vec::new()
    }
}

impl Drop for Prompts {
    fn drop(&mut self) {
        #[cfg(windows)]
        winprompt::restore(&self.raised);
    }
}

#[cfg(windows)]
mod winprompt {
    use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HWND, LPARAM, RECT};
    use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_READOBJECTS, UOI_NAME};
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetForegroundWindow, GetSystemMetrics, GetWindow, GetWindowLongW, GetWindowRect, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow,
        IsWindowVisible, SetWindowPos, GWL_EXSTYLE, GW_OWNER, HWND_NOTOPMOST, HWND_TOPMOST, SM_CXSCREEN, SM_CYSCREEN, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW,
        WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
    };

    /// True while the secure desktop has input (UAC on the secure desktop, Ctrl+Alt+Del, the
    /// lock screen): a user process cannot open it, or it is not "Default".
    fn secure_desktop() -> bool {
        unsafe {
            let h = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
            if h.is_null() {
                return true;
            }
            let mut buf = [0u16; 64];
            let mut need = 0u32;
            let ok = GetUserObjectInformationW(h as _, UOI_NAME, buf.as_mut_ptr().cast(), (buf.len() * 2) as u32, &mut need) != 0;
            CloseDesktop(h);
            if !ok {
                return false;
            }
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            !String::from_utf16_lossy(&buf[..len]).eq_ignore_ascii_case("default")
        }
    }

    fn wstr(f: impl FnOnce(*mut u16, i32) -> i32) -> String {
        let mut buf = [0u16; 260];
        let n = f(buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
        String::from_utf16_lossy(&buf[..n.min(buf.len())])
    }

    fn class(h: HWND) -> String {
        wstr(|p, n| unsafe { GetClassNameW(h, p, n) })
    }

    fn title(h: HWND) -> String {
        wstr(|p, n| unsafe { GetWindowTextW(h, p, n) })
    }

    fn pid_of(h: HWND) -> u32 {
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(h, &mut pid) };
        pid
    }

    fn exe_of(pid: u32) -> String {
        unsafe {
            let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if p.is_null() {
                return String::new();
            }
            let mut buf = [0u16; 520];
            let mut n = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(p, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n) != 0;
            CloseHandle(p);
            if !ok {
                return String::new();
            }
            let path = String::from_utf16_lossy(&buf[..n as usize]);
            path.rsplit('\\').next().unwrap_or("").to_ascii_lowercase()
        }
    }

    /// A dialog: the standard dialog class, or a window owned by another, that does not cover
    /// the screen and is not a tool window (tooltips, floating palettes).
    fn is_dialog(h: HWND) -> bool {
        unsafe {
            if IsWindowVisible(h) == 0 || IsIconic(h) != 0 {
                return false;
            }
            if (GetWindowLongW(h, GWL_EXSTYLE) as u32) & WS_EX_TOOLWINDOW != 0 {
                return false;
            }
            let c = class(h);
            if matches!(c.as_str(), "Shell_TrayWnd" | "Shell_SecondaryTrayWnd" | "Progman" | "WorkerW") {
                return false;
            }
            let mut r: RECT = std::mem::zeroed();
            GetWindowRect(h, &mut r);
            let (w, hh) = (r.right - r.left, r.bottom - r.top);
            let (sw, sh) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
            if w <= 40 || hh <= 30 || (w >= sw * 9 / 10 && hh >= sh * 9 / 10) {
                return false;
            }
            c == "#32770" || !GetWindow(h, GW_OWNER).is_null()
        }
    }

    pub fn foreground_prompt() -> Option<String> {
        if secure_desktop() {
            return Some("Windows secure desktop (a UAC or sign-in prompt)".into());
        }
        let h = unsafe { GetForegroundWindow() };
        if h.is_null() {
            return None;
        }
        let exe = exe_of(pid_of(h));
        if matches!(exe.as_str(), "consent.exe" | "credentialuibroker.exe" | "logonui.exe") {
            return Some(format!("Windows prompt ({exe})"));
        }
        if is_dialog(h) {
            let t = title(h);
            return Some(if t.is_empty() { format!("dialog ({exe})") } else { format!("dialog \"{t}\" ({exe})") });
        }
        None
    }

    unsafe extern "system" fn collect(h: HWND, l: LPARAM) -> BOOL {
        let v = &mut *(l as *mut Vec<HWND>);
        v.push(h);
        1
    }

    /// Makes each dialog not yet raised topmost (without taking the focus); returns their titles.
    /// A dialog of a process running at a higher integrity level (an elevated installer) cannot
    /// be moved by the agent, and stays where it is.
    pub fn raise_new_dialogs(raised: &mut Vec<isize>) -> Vec<String> {
        let mut all: Vec<HWND> = Vec::new();
        unsafe { EnumWindows(Some(collect), &mut all as *mut Vec<HWND> as LPARAM) };
        raised.retain(|&h| unsafe { IsWindow(h as HWND) != 0 });
        let me = std::process::id();
        let mut out = Vec::new();
        for h in all {
            if raised.contains(&(h as isize)) || pid_of(h) == me || !is_dialog(h) {
                continue;
            }
            unsafe {
                if (GetWindowLongW(h, GWL_EXSTYLE) as u32) & WS_EX_TOPMOST != 0 {
                    continue;
                }
                if SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW) != 0 {
                    raised.push(h as isize);
                    let t = title(h);
                    out.push(if t.is_empty() { exe_of(pid_of(h)) } else { t });
                }
            }
        }
        out
    }

    pub fn restore(raised: &[isize]) {
        for &h in raised {
            unsafe {
                if IsWindow(h as HWND) != 0 {
                    SetWindowPos(h as HWND, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_that_runs_too_long_is_stopped() {
        #[cfg(unix)]
        {
            let t = Instant::now();
            assert!(!run(&["sleep", "5"], Duration::from_millis(200)));
            assert!(t.elapsed() < Duration::from_secs(2));
            assert!(run(&["true"], Duration::from_secs(5)));
            assert!(!run(&["false"], Duration::from_secs(5)));
        }
        assert!(!run(&["/nonexistent/it-ai-no-such-program"], Duration::from_secs(1)));
    }

    #[test]
    fn macos_system_prompts_are_recognised() {
        assert!(mac_prompt_app("SecurityAgent") && mac_prompt_app("coreautha") && mac_prompt_app("UserNotificationCenter"));
        assert!(!mac_prompt_app("Finder") && !mac_prompt_app("Google Chrome") && !mac_prompt_app("Terminal"));
        let mut p = Prompts::new();
        let _ = p.tick();
        drop(p);
    }

    #[test]
    fn hold_is_idempotent_and_released_on_drop() {
        let mut h = Hold::new();
        assert!(!h.held());
        h.set(false);
        h.set(true);
        h.set(true);
        assert!(h.held());
        h.tick();
        h.set(false);
        assert!(!h.held());
        h.set(true);
        drop(h);
    }
}
