// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The person signed in at the screen, their desktop's environment, and programs run as them.
use super::display::{Ask, Screen};
use crate::assist::Person;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(super) const HELPER: &str = "--extra-screen-helper";
const WANT: [&str; 4] = ["WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_SESSION_TYPE"];

pub(super) struct Desk {
    who: Person,
    env: BTreeMap<String, String>,
}

/// Runs `c` for at most `limit`; what it printed, when it ended well.
fn output(mut c: Command, input: &[u8], limit: Duration) -> Option<String> {
    let mut p = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    if let Some(mut i) = p.stdin.take() {
        let _ = i.write_all(input);
    }
    let out = p.stdout.take()?;
    let t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut std::io::Read::take(out, 4 << 20), &mut s);
        s
    });
    let end = Instant::now() + limit;
    loop {
        match p.try_wait() {
            Ok(Some(st)) => return t.join().ok().filter(|_| st.success()),
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = p.kill();
                let _ = p.wait();
                return None;
            }
        }
    }
}

fn root_cmd(prog: &str, args: &[&str]) -> Option<String> {
    let mut c = Command::new(prog);
    c.args(args);
    output(c, b"", Duration::from_secs(5))
}

pub(super) fn in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).chain(["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from)).map(|d| d.join(name)).find(|p| p.is_file())
}

/// Whether a display server of this environment answers to the names in it.
fn usable(env: &mut BTreeMap<String, String>, run: &str) -> bool {
    env.retain(|k, v| WANT.contains(&k.as_str()) && !v.is_empty());
    if env.get("XDG_SESSION_TYPE").is_some_and(|t| t == "x11") {
        env.remove("WAYLAND_DISPLAY");
    }
    if env.get("WAYLAND_DISPLAY").is_some_and(|w| !Path::new(run).join(w).exists()) {
        env.remove("WAYLAND_DISPLAY");
    }
    if env.get("DISPLAY").and_then(|d| d.strip_prefix(':')).is_some_and(|d| !Path::new(&format!("/tmp/.X11-unix/X{}", d.split('.').next().unwrap_or(""))).exists()) {
        env.remove("DISPLAY");
    }
    // On Wayland, DISPLAY alone is the compatibility server: the desktop is still starting.
    env.contains_key("WAYLAND_DISPLAY") || (env.contains_key("DISPLAY") && env.get("XDG_SESSION_TYPE").is_none_or(|t| t != "wayland"))
}

fn pairs(text: &str, sep: char) -> BTreeMap<String, String> {
    // systemctl quotes a value with unusual characters as $'…'.
    let plain = |v: &str| v.strip_prefix("$'").and_then(|v| v.strip_suffix('\'')).unwrap_or(v).to_string();
    text.split(sep).filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), plain(v))).collect()
}

impl Desk {
    pub fn find() -> Option<Desk> {
        let who = crate::runas::at_the_desktop()?;
        let run = if who.change { format!("/run/user/{}", who.uid) } else { std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{}", who.uid)) };
        let mut d = Desk { who, env: BTreeMap::new() };
        let mut env: BTreeMap<String, String> = if d.who.change { BTreeMap::new() } else { WANT.iter().filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v))).collect() };
        if usable(&mut env, &run) {
            d.env = env;
            return Some(d);
        }
        // Their service manager knows the desktop's environment on GNOME, KDE and most others.
        let mut c = d.command(Path::new("systemctl"));
        c.args(["--user", "show-environment"]);
        let mut env = pairs(&output(c, b"", Duration::from_secs(5)).unwrap_or_default(), '\n');
        if !usable(&mut env, &run) {
            env = scan(d.who.uid, &run);
        }
        d.env = env;
        Some(d)
    }

    pub fn has_display(&self) -> bool {
        !self.env.is_empty()
    }


    /// `prog` as this person, in their desktop session and in nothing else of the agent's.
    pub fn command(&self, prog: &Path) -> Command {
        let mut c = Command::new(prog);
        if self.who.change {
            let run = format!("/run/user/{}", self.who.uid);
            c.env_clear().envs([
                ("HOME", self.who.home.as_str()),
                ("USER", &self.who.name),
                ("LOGNAME", &self.who.name),
                ("PATH", "/usr/local/bin:/usr/bin:/bin"),
                ("LANG", "C.UTF-8"),
                ("XDG_RUNTIME_DIR", &run),
                ("DBUS_SESSION_BUS_ADDRESS", &format!("unix:path={run}/bus")),
            ]);
            // As root, std empties the list of extra groups with it.
            c.gid(self.who.gid).uid(self.who.uid);
        }
        for k in WANT {
            match self.env.get(k) {
                Some(v) => c.env(k, v),
                None => c.env_remove(k),
            };
        }
        c.current_dir("/");
        unsafe {
            c.pre_exec(|| match libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            })
        };
        c
    }

    /// The main monitor's modes, or a change of them, through the helper.
    pub fn display(&self, ask: &Ask) -> Result<Screen, String> {
        // By descriptor: this program may be in a folder the person can't enter (/root).
        let exe = std::fs::File::open("/proc/self/exe").map_err(|e| e.to_string())?;
        let fd = exe.as_raw_fd();
        let mut c = self.command(Path::new(&format!("/proc/self/fd/{fd}")));
        c.arg(HELPER);
        unsafe {
            c.pre_exec(move || match libc::fcntl(fd, libc::F_SETFD, 0) {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            })
        };
        let line = serde_json::to_string(ask).map_err(|e| e.to_string())? + "\n";
        let out = output(c, line.as_bytes(), Duration::from_secs(12)).ok_or("the desktop did not answer about its monitor")?;
        let v: serde_json::Value = serde_json::from_str(out.trim()).map_err(|_| "the desktop did not answer about its monitor")?;
        match v.get("error").and_then(|e| e.as_str()) {
            Some(e) => Err(e.to_string()),
            None => serde_json::from_value(v["screen"].clone()).map_err(|e| e.to_string()),
        }
    }

    /// Whether the lock screen is on, or another session is in front of theirs.
    pub fn locked(&self) -> bool {
        let list = root_cmd("loginctl", &["list-sessions", "--no-legend"]).unwrap_or_default();
        let uid = self.who.uid.to_string();
        let id = list.lines().map(|l| l.split_whitespace().collect::<Vec<_>>()).find(|w| w.get(1) == Some(&uid.as_str()) && w.contains(&"seat0")).map(|w| w[0].to_string());
        let Some(id) = id else { return false };
        let p = pairs(&root_cmd("loginctl", &["show-session", &id, "-p", "LockedHint", "-p", "Active"]).unwrap_or_default(), '\n');
        p.get("LockedHint").is_some_and(|v| v == "yes") || p.get("Active").is_some_and(|v| v == "no")
    }

    /// Keeps the desktop from going idle while the picture is up. Ends with the agent.
    pub fn awake(&self) -> Option<Child> {
        let mut c = self.command(&in_path("gnome-session-inhibit")?);
        let pid = std::process::id().to_string();
        c.args(["--app-id", "it-ai", "--reason", "Extra screen", "--inhibit", "idle", "tail", "--pid", &pid, "-f", "/dev/null"]);
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).spawn().ok()
    }
}

/// The environment of one of the person's own programs on the desktop.
fn scan(uid: u32, run: &str) -> BTreeMap<String, String> {
    use std::os::unix::fs::MetadataExt;
    let mut x = BTreeMap::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if !e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) || e.metadata().map(|m| m.uid()).ok() != Some(uid) {
            continue;
        }
        let raw = std::fs::read(e.path().join("environ")).unwrap_or_default();
        let mut env = pairs(&String::from_utf8_lossy(&raw), '\0');
        // Not a remote sign-in with a display of its own.
        if env.contains_key("SSH_CONNECTION") || !usable(&mut env, run) {
            continue;
        }
        if env.contains_key("WAYLAND_DISPLAY") {
            return env;
        }
        x = env;
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_display_that_is_there_counts() {
        let d = std::env::temp_dir().join(format!("it-ai-xs-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("wayland-0"), "").unwrap();
        let run = d.to_str().unwrap();
        let mut e = pairs("HOME=/h\nWAYLAND_DISPLAY=wayland-0\nDISPLAY=:9876\nXAUTHORITY=$'/run/a b'\n", '\n');
        assert!(usable(&mut e, run));
        assert_eq!(e, BTreeMap::from([("WAYLAND_DISPLAY".into(), "wayland-0".into()), ("XAUTHORITY".into(), "/run/a b".into())]));
        // Left over from an earlier Wayland session.
        let mut e = pairs("WAYLAND_DISPLAY=wayland-0\0XDG_SESSION_TYPE=x11\0DISPLAY=:9876\0", '\0');
        assert!(!usable(&mut e, run));
        std::fs::create_dir_all("/tmp/.X11-unix").unwrap();
        let x = format!("{}", 20000 + std::process::id() % 10000);
        std::fs::write(format!("/tmp/.X11-unix/X{x}"), "").unwrap();
        assert!(usable(&mut pairs(&format!("DISPLAY=:{x}.0"), '\n'), run));
        assert!(!usable(&mut pairs(&format!("DISPLAY=:{x}\nXDG_SESSION_TYPE=wayland"), '\n'), run), "Wayland, still starting");
        let _ = std::fs::remove_file(format!("/tmp/.X11-unix/X{x}"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_program_that_hangs_is_ended() {
        let t = Instant::now();
        let mut c = Command::new("sleep");
        c.arg("20");
        assert!(output(c, b"", Duration::from_millis(200)).is_none());
        assert!(t.elapsed() < Duration::from_secs(5));
        assert_eq!(output(Command::new("cat"), b"hi", Duration::from_secs(5)).as_deref(), Some("hi"));
    }
}
