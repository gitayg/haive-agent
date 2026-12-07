// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// `itai shell <device>` — an interactive shell on a device, end to end.
//
// The agent's PTY shell (`/shell/open|read|input|resize|close`), driven through the same
// `Controller::call_device` as every other command, but marked private: it goes LAN-direct or end
// to end (E2E1) and never through the hub relay, where the hub could read what is typed and shown.
// On a device under strict governance, opening the shell is a privileged request an approver
// approves (the usual `--wait`); after that only this controller may use that shell, and the
// device audits each line typed into it.
//
// Output is long-polled (`/shell/read?from=N`); input is sent as it is typed, coalescing what
// arrives while one send is on its way. Ctrl-] ends the session.
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use it_ai_direct::{Controller, Op};
use tokio::sync::mpsc;

use crate::Opts;

type R = Result<(), Box<dyn std::error::Error>>;

/// Ctrl-]: end the session (as telnet and ssh's escape do), whatever runs in the shell.
const DETACH: u8 = 0x1d;
const READ_TIMEOUT: Duration = Duration::from_secs(40);
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn run(ctl: &Controller, target: &str, o: Opts) -> R {
    let open = Op::post("shell/open").private().timeout(SEND_TIMEOUT);
    let v = crate::device_step(ctl, target, open, o).await?;
    if let serde_json::Value::String(s) = &v {
        return Err(s.clone().into());
    }
    let Some(sid) = v.get("sid").and_then(|x| x.as_str()).map(String::from) else {
        return Err(v.get("error").and_then(|x| x.as_str()).unwrap_or("the device did not open a shell").into());
    };
    eprintln!("itai: shell open on {target} (Ctrl-] ends it)\r");
    let raw = term::Raw::enter();
    let mut size = term::size();
    if let Some((cols, rows)) = size {
        resize(ctl, target, &sid, cols, rows).await;
    }

    let ended = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    {
        let ended = ended.clone();
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 4096];
            while !ended.load(Ordering::Relaxed) {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    let reader = async {
        let mut from = 0usize;
        let mut failures = 0;
        let why = loop {
            let op = Op::get("shell/read").query("sid", sid.clone()).query("from", from.to_string()).private().timeout(READ_TIMEOUT);
            match ctl.call_device(target, op).await {
                Ok(r) if r.status().is_success() => {
                    failures = 0;
                    let done = r.headers().get("X-Shell-Ended").is_some();
                    let b = r.bytes().await.unwrap_or_default();
                    from += b.len();
                    let mut out = std::io::stdout();
                    let _ = out.write_all(&b);
                    let _ = out.flush();
                    if done {
                        break None;
                    }
                }
                Ok(r) if r.status() == 404 => break None,
                Ok(r) => {
                    let st = r.status().as_u16();
                    break Some(format!("HTTP {st}: {}", String::from_utf8_lossy(&r.bytes().await.unwrap_or_default())));
                }
                Err(e) => {
                    failures += 1;
                    if failures >= 3 {
                        break Some(e);
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            if ended.load(Ordering::Relaxed) {
                break None;
            }
        };
        ended.store(true, Ordering::Relaxed);
        why
    };

    let writer = async {
        while !ended.load(Ordering::Relaxed) {
            let mut chunk = match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    let now = term::size();
                    if now != size {
                        size = now;
                        if let Some((cols, rows)) = now {
                            resize(ctl, target, &sid, cols, rows).await;
                        }
                    }
                    continue;
                }
            };
            while let Ok(more) = rx.try_recv() {
                chunk.extend_from_slice(&more);
            }
            if let Some(i) = chunk.iter().position(|b| *b == DETACH) {
                chunk.truncate(i);
                if !chunk.is_empty() {
                    let _ = send(ctl, target, &sid, chunk).await;
                }
                break;
            }
            if let Err(e) = send(ctl, target, &sid, chunk).await {
                ended.store(true, Ordering::Relaxed);
                return Some(e);
            }
        }
        ended.store(true, Ordering::Relaxed);
        None
    };

    let (read_err, write_err) = tokio::join!(reader, writer);
    let close = Op::post("shell/close").query("sid", sid.clone()).private().timeout(SEND_TIMEOUT);
    let _ = ctl.call_device(target, close).await;
    drop(raw);
    eprintln!();
    match read_err.or(write_err) {
        Some(e) => Err(e.into()),
        None => {
            eprintln!("itai: shell closed");
            Ok(())
        }
    }
}

async fn send(ctl: &Controller, target: &str, sid: &str, bytes: Vec<u8>) -> Result<(), String> {
    let op = Op::post_bytes("shell/input", bytes).query("sid", sid.to_string()).private().timeout(SEND_TIMEOUT);
    let r = ctl.call_device(target, op).await?;
    if r.status().is_success() {
        return Ok(());
    }
    let st = r.status().as_u16();
    Err(format!("input: HTTP {st}: {}", String::from_utf8_lossy(&r.bytes().await.unwrap_or_default())))
}

async fn resize(ctl: &Controller, target: &str, sid: &str, cols: u16, rows: u16) {
    let op = Op::post("shell/resize").query("sid", sid.to_string()).query("cols", cols.to_string()).query("rows", rows.to_string()).private().timeout(SEND_TIMEOUT);
    let _ = ctl.call_device(target, op).await;
}

#[cfg(unix)]
mod term {
    /// The terminal in raw mode while this lives (keys go to the device as typed, Ctrl-C
    /// included), restored when it is dropped. Nothing when stdin is not a terminal.
    pub struct Raw(Option<libc::termios>);

    impl Raw {
        pub fn enter() -> Raw {
            unsafe {
                if libc::isatty(0) != 1 {
                    return Raw(None);
                }
                let mut t: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(0, &mut t) != 0 {
                    return Raw(None);
                }
                let saved = t;
                libc::cfmakeraw(&mut t);
                if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
                    return Raw(None);
                }
                Raw(Some(saved))
            }
        }
    }

    impl Drop for Raw {
        fn drop(&mut self) {
            if let Some(t) = self.0 {
                unsafe {
                    libc::tcsetattr(0, libc::TCSANOW, &t);
                }
            }
        }
    }

    /// The terminal's columns and rows.
    pub fn size() -> Option<(u16, u16)> {
        unsafe {
            let mut w: libc::winsize = std::mem::zeroed();
            if libc::ioctl(1, libc::TIOCGWINSZ, &mut w) == 0 && w.ws_col > 0 && w.ws_row > 0 {
                Some((w.ws_col, w.ws_row))
            } else {
                None
            }
        }
    }
}

#[cfg(not(unix))]
mod term {
    /// Windows: the console stays in line mode (keys are sent a line at a time).
    pub struct Raw;

    impl Raw {
        pub fn enter() -> Raw {
            Raw
        }
    }

    pub fn size() -> Option<(u16, u16)> {
        None
    }
}
