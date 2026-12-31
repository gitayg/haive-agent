// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The full-screen player: mpv as the person at the screen, with a fixed command line.
use super::desk::Desk;
use super::h264::{Frame, Queue};
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// mpv's exit code when the person at the screen ended it: Esc, or closing the window.
const BY_PERSON: i32 = 4;
const KEYS: &str = "ESC quit 4\nq quit 4\nCLOSE_WIN quit 4\n";

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Over {
    Person,
    Failed(String),
}

pub(super) struct Player {
    child: Arc<Mutex<Child>>,
    queue: Arc<Queue>,
    over: Arc<Mutex<Option<Over>>>,
    stopped: Arc<AtomicBool>,
    awake: Option<Child>,
}

fn args(connector: Option<&str>, keys: &str) -> Vec<String> {
    let mut a: Vec<String> = [
        "--no-config",
        "--profile=low-latency",
        "--untimed",
        "--no-audio",
        "--fs",
        "--vo=wlshm,x11,gpu",
        "--hwdec=no",
        "--demuxer=lavf",
        "--demuxer-lavf-format=h264",
        // A newer frame replaces one that waits for the monitor.
        "--wayland-disable-vsync=yes",
        "--opengl-swapinterval=0",
        // Nothing of mpv's own at the keyboard, the mouse or on the network.
        "--input-builtin-bindings=no",
        "--load-scripts=no",
        "--osc=no",
        "--ytdl=no",
        "--window-dragging=no",
        "--cursor-autohide=always",
        "--title=Extra screen",
        "--osd-playing-msg=Extra screen: press Esc to end it",
        "--osd-playing-msg-duration=4000",
        "--msg-level=all=error",
        "--no-input-terminal",
    ]
    .map(String::from)
    .into();
    a.push(format!("--input-conf={keys}"));
    if let Some(c) = connector {
        a.push(format!("--fs-screen-name={c}"));
    }
    a.push("-".into());
    a
}

impl Player {
    /// `connector`: which monitor, when there are several.
    pub fn start(desk: &Desk, connector: Option<&str>) -> Result<Player, String> {
        let exe = super::setup::player().ok_or("mpv is not installed")?;
        // Its own keys, from a file anyone may read and only root (or this agent's account) may write.
        let keys = super::dir().join("extra-screen.keys");
        let mut c = desk.command(&exe);
        // Through a pipe of its own: the agent's folder is closed to the person.
        let _ = std::fs::write(&keys, KEYS);
        let f = std::fs::File::open(&keys).map_err(|e| format!("{}: {e}", keys.display()))?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&f);
        c.args(args(connector, &format!("/proc/self/fd/{fd}")));
        unsafe {
            c.pre_exec(move || match libc::fcntl(fd, libc::F_SETFD, 0) {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            })
        };
        let mut child = c.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).process_group(0).spawn().map_err(|e| format!("mpv: {e}"))?;
        let (mut input, err) = (child.stdin.take().unwrap(), child.stderr.take().unwrap());
        let p = Player { child: Arc::new(Mutex::new(child)), queue: Arc::default(), over: Arc::default(), stopped: Arc::default(), awake: desk.awake() };
        let q = p.queue.clone();
        std::thread::spawn(move || {
            while let Some(f) = q.pop() {
                if input.write_all(&f).is_err() {
                    break;
                }
                q.taken();
            }
        });
        let words = Arc::new(Mutex::new(String::new()));
        let w = words.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 1024];
            let mut err = err;
            while let Ok(n @ 1..) = err.read(&mut b) {
                let mut w = w.lock().unwrap();
                w.push_str(&String::from_utf8_lossy(&b[..n]));
                let cut = w.len().saturating_sub(2000);
                let cut = (cut..w.len()).find(|i| w.is_char_boundary(*i)).unwrap_or(0);
                w.drain(..cut);
            }
        });
        let (child, over, q, stopped) = (p.child.clone(), p.over.clone(), p.queue.clone(), p.stopped.clone());
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(40));
            let Ok(Some(st)) = child.lock().unwrap().try_wait() else { continue };
            q.close();
            let why = match st.code() {
                Some(BY_PERSON) if !stopped.load(Ordering::Relaxed) => Over::Person,
                _ => {
                    std::thread::sleep(Duration::from_millis(50));
                    let w = words.lock().unwrap();
                    Over::Failed(w.lines().rev().find(|l| !l.trim().is_empty()).map(|l| l.trim().chars().take(200).collect()).unwrap_or_else(|| format!("the player ended ({st})")))
                }
            };
            *over.lock().unwrap() = Some(why);
            return;
        });
        Ok(p)
    }

    /// True when the sender should send a keyframe.
    pub fn show(&self, f: Frame) -> bool {
        self.queue.push(f)
    }

    pub fn over(&self) -> Option<Over> {
        self.over.lock().unwrap().clone()
    }

    pub fn dropped(&self) -> u64 {
        self.queue.dropped()
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.queue.close();
        let signal = |s| {
            let mut c = self.child.lock().unwrap();
            // Not after it was waited for: its number may be another program's by then.
            if let Ok(None) = c.try_wait() {
                unsafe { libc::killpg(c.id() as i32, s) };
                return true;
            }
            false
        };
        signal(libc::SIGTERM);
        let end = Instant::now() + Duration::from_millis(700);
        while self.over().is_none() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        signal(libc::SIGKILL);
        if let Some(mut c) = self.awake.take() {
            unsafe { libc::killpg(c.id() as i32, libc::SIGTERM) };
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
