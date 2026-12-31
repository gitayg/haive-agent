// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The picture's window as the agent sees it: a helper in the session of the person at the screen
//! (view.rs), fed through a pipe.
use super::common::Over;
use super::desk::{self, Desk};
use super::h264::{Frame, Queue};
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Then the monitor's name, empty for the main one.
pub(super) const VIEW: &str = "--extra-screen-view=";
/// The helper's exit code when the person at the screen ended it.
pub(super) const BY_PERSON: i32 = 4;

pub struct Player {
    proc: Arc<crate::runas::Proc>,
    queue: Arc<Queue>,
    over: Arc<Mutex<Option<Over>>>,
    stopped: Arc<AtomicBool>,
    /// The window lost its decoder and starts again at a keyframe.
    again: Arc<AtomicBool>,
}

impl Player {
    pub fn start(_: &Desk, connector: Option<&str>) -> Result<Player, String> {
        let (proc, mut input, output) = desk::start(&format!("\"{VIEW}{}\"", connector.unwrap_or("")))?;
        let p = Player { proc: Arc::new(proc), queue: Arc::default(), over: Arc::default(), stopped: Arc::default(), again: Arc::default() };
        let q = p.queue.clone();
        std::thread::spawn(move || {
            while let Some(f) = q.pop() {
                if input.write_all(&(f.len() as u32).to_le_bytes()).and_then(|_| input.write_all(&f)).is_err() {
                    break;
                }
                q.taken();
            }
        });
        let words = Arc::new(Mutex::new(String::new()));
        let (w, again) = (words.clone(), p.again.clone());
        std::thread::spawn(move || {
            for l in BufReader::new(output).lines().map_while(Result::ok) {
                match l.split_once(' ') {
                    Some(("error", e)) => *w.lock().unwrap() = e.chars().take(200).collect(),
                    _ if l == "keyframe" => again.store(true, Ordering::Relaxed),
                    _ => {}
                }
            }
        });
        let (proc, over, q, stopped) = (p.proc.clone(), p.over.clone(), p.queue.clone(), p.stopped.clone());
        std::thread::spawn(move || {
            let code = loop {
                if let Some(c) = proc.code(60_000) {
                    break c;
                }
            };
            q.close();
            let why = if code == BY_PERSON && !stopped.load(Ordering::Relaxed) {
                Over::Person
            } else {
                std::thread::sleep(Duration::from_millis(50));
                let w = words.lock().unwrap().clone();
                Over::Failed(if w.is_empty() { format!("the picture's window ended ({code:#x})") } else { w })
            };
            *over.lock().unwrap() = Some(why);
        });
        Ok(p)
    }

    /// True when the sender should send a keyframe.
    pub fn show(&self, f: Frame) -> bool {
        self.queue.push(f) | self.again.swap(false, Ordering::Relaxed)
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
        // The end of its input ends it.
        self.queue.close();
        if self.proc.code(700).is_none() {
            self.proc.kill();
        }
    }
}
