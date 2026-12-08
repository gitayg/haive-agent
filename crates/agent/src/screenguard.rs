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
