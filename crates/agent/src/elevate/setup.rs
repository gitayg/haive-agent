// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! `--root-setup <home> <agent args…>`, run as root by `elevate`: install this agent as the root
//! service with the identity it has in `<home>`, wait for the hub to answer it, or undo it all.
use std::time::Duration;

pub const TRIAL: Duration = Duration::from_secs(120);

#[cfg(not(target_os = "linux"))]
pub fn main(_home: &str, _args: Vec<String>) -> i32 {
    println!("{}only on Linux", super::FAILED);
    1
}
#[cfg(not(target_os = "linux"))]
pub fn hub_answered() {}

#[cfg(target_os = "linux")]
pub use linux::{hub_answered, main};

#[cfg(target_os = "linux")]
mod linux {
    use super::super::{is_root, DONE, FAILED, STARTED};
    use super::TRIAL;
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// Where the service's program goes when the agent's own file is one a user could replace.
    const PROGRAM: &str = "/usr/local/bin/it-ai-agent";
    /// Present while the new service has not been answered by the hub yet.
    const MARK: &str = "root-trial";
    /// What makes the device the same one to its hub, and what the hub set on it.
    const STATE: [&str; 9] =
        ["relay.cred", "device-mldsa.key", "hub-move.json", "lan-password", "schedules.json", "gov-policy.json", "gov-audit.jsonl", "gov-audit.sent", "gov-used.json"];
    const MAX_STATE: u64 = 64 * 1024 * 1024;

    /// Never panics on a closed pipe: the agent that started this may have gone.
    fn say(s: &str) {
        let mut o = std::io::stdout();
        let _ = writeln!(o, "{s}").and_then(|_| o.flush());
    }

    fn systemctl(args: &[&str]) -> bool {
        std::process::Command::new("systemctl").args(args).stdin(std::process::Stdio::null()).output().is_ok_and(|o| o.status.success())
    }

    /// `p` and every folder above it belong to root and only root can change them.
    pub(super) fn only_roots(p: &Path) -> bool {
        p.is_absolute() && p.ancestors().all(|a| std::fs::symlink_metadata(a).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0 && !m.file_type().is_symlink()))
    }

    /// A plain file of `uid` in the user's folder: never through a link, so root is not made to
    /// read something else.
    pub(super) fn read_theirs(p: &Path, uid: u32) -> std::io::Result<Option<Vec<u8>>> {
        let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != uid || m.len() > MAX_STATE {
            return Err(std::io::Error::other("not a plain file of the agent's account"));
        }
        let mut b = Vec::new();
        f.take(MAX_STATE).read_to_end(&mut b)?;
        Ok(Some(b))
    }

    fn write_private(p: &Path, b: &[u8], mode: u32) -> std::io::Result<()> {
        let tmp = p.with_file_name(format!(".{}.{}", p.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        f.write_all(b)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, p)
    }

    /// What was put in place, to take it back.
    #[derive(Default)]
    pub(super) struct Undo {
        made: Vec<PathBuf>,
        /// (kept aside, where it was)
        moved: Vec<(PathBuf, PathBuf)>,
        service: bool,
    }

    impl Undo {
        pub(super) fn put(&mut self, p: &Path, b: &[u8], mode: u32) -> std::io::Result<()> {
            if std::fs::symlink_metadata(p).is_ok() {
                let aside = p.with_file_name(format!("{}.before-root", p.file_name().unwrap_or_default().to_string_lossy()));
                std::fs::rename(p, &aside)?;
                self.moved.push((aside, p.to_path_buf()));
            }
            write_private(p, b, mode)?;
            self.made.push(p.to_path_buf());
            Ok(())
        }
        pub(super) fn undo(self) {
            if self.service {
                systemctl(&["disable", "--now", "it-ai.service"]);
            }
            for p in &self.made {
                let _ = std::fs::remove_file(p);
            }
            for (aside, p) in &self.moved {
                let _ = std::fs::rename(aside, p);
            }
            if self.service {
                systemctl(&["daemon-reload"]);
            }
        }
        fn keep(self) {
            for (aside, _) in &self.moved {
                let _ = std::fs::remove_file(aside);
            }
        }
    }

    fn install(u: &mut Undo, home: &Path, args: &[String], root: &Path) -> Result<(), String> {
        let e = |what: &str| { let what = what.to_string(); move |e: std::io::Error| format!("{what}: {e}") };
        let theirs = home.join(".it-ai");
        let m = std::fs::symlink_metadata(&theirs).map_err(e("the agent's folder"))?;
        if !m.is_dir() {
            return Err("the agent's folder is not a folder".into());
        }
        let cred = read_theirs(&theirs.join("relay.cred"), m.uid()).map_err(e("relay.cred"))?;
        let own = cred.as_deref().and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok()).is_some_and(|v| v["device"].is_string());
        if !own {
            return Err("this agent does not hold its own credential yet; try again once it has been connected for a minute".into());
        }
        let exe = std::env::current_exe().map_err(e("this program"))?;
        let program = if only_roots(&exe) {
            exe
        } else {
            let b = std::fs::read("/proc/self/exe").map_err(e("this program"))?;
            u.put(Path::new(PROGRAM), &b, 0o755).map_err(e(PROGRAM))?;
            PathBuf::from(PROGRAM)
        };
        let dir = root.join(".it-ai");
        std::fs::create_dir_all(&dir).and_then(|_| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))).map_err(e("root's folder"))?;
        for n in STATE {
            if let Some(b) = read_theirs(&theirs.join(n), m.uid()).map_err(e(n))? {
                u.put(&dir.join(n), &b, 0o600).map_err(e(n))?;
            }
        }
        u.put(&dir.join(MARK), b"", 0o600).map_err(e(MARK))?;
        let unit = crate::persistence::unit_path();
        u.put(&unit, crate::persistence::service_unit(&program, args, root).as_bytes(), 0o644).map_err(e("the service file"))?;
        u.service = true;
        if !systemctl(&["daemon-reload"]) || !systemctl(&["enable", "--now", "it-ai.service"]) {
            return Err("systemd did not start the service".into());
        }
        Ok(())
    }

    pub fn main(home: &str, args: Vec<String>) -> i32 {
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        // su keeps the caller's PATH: root must not run a `systemctl` of theirs.
        std::env::set_var("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        let fail = |e: &str| {
            say(&format!("{FAILED}{}", e.replace('\n', " ")));
            1
        };
        if !is_root() {
            return fail("this is not running as root");
        }
        let Some(root) = crate::agenthome::passwd_home(0) else { return fail("root has no home folder") };
        if crate::persistence::unit_path().exists() {
            return fail("a root service is already installed");
        }
        say(STARTED);
        let mut u = Undo::default();
        if let Err(e) = install(&mut u, Path::new(home), &args, &root) {
            u.undo();
            return fail(&e);
        }
        let (mark, until) = (root.join(".it-ai").join(MARK), Instant::now() + TRIAL);
        while mark.exists() {
            if Instant::now() > until {
                u.undo();
                return fail("the root service started but the hub did not hear from it, so the previous agent stays");
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        // One copy of the credential: the account it came from has no more use for it.
        for n in STATE {
            let _ = std::fs::remove_file(Path::new(home).join(".it-ai").join(n));
        }
        u.keep();
        say(DONE);
        0
    }

    /// The hub answered this agent: if it is a new root service, that ends its trial.
    pub fn hub_answered() {
        static SAID: AtomicBool = AtomicBool::new(false);
        if is_root() && !SAID.swap(true, Ordering::Relaxed) {
            let _ = std::fs::remove_file(Path::new(&crate::persistence::home()).join(".it-ai").join(MARK));
        }
    }

    #[cfg(test)]
    mod tests;
}
