// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! H.264 (Annex B) cut into frames, and the frames that wait for the player.
use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Marks the end of a frame. A decoder holds a frame until it sees the next one begin; this after
/// each makes it show at once (measured with mpv: 3 ms instead of 19 ms at 60 fps).
pub(super) const END: [u8; 6] = [0, 0, 0, 1, 9, 0xF0];
/// More than any frame: what arrives is not H.264.
const MAX_FRAME: usize = 16 << 20;

#[derive(Debug, PartialEq, Clone)]
pub(super) struct Frame {
    pub data: Vec<u8>,
    pub key: bool,
}

/// Cuts the stream into frames. A frame ends where the next one begins, or at an access unit
/// delimiter: a sender that puts one after each frame has it shown without waiting for the next.
#[derive(Default)]
pub(super) struct Cutter {
    buf: Vec<u8>,
    /// Bytes of `buf` already looked at.
    at: usize,
    picture: bool,
    key: bool,
}

impl Cutter {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Frame>, String> {
        self.buf.extend_from_slice(bytes);
        let mut out = vec![];
        // A start code, the header byte and one byte of the slice.
        while self.at + 5 <= self.buf.len() || (self.at + 4 <= self.buf.len() && self.buf[self.at + 3] & 31 == 9) {
            let b = &self.buf[self.at..];
            if b[..3] != [0, 0, 1] {
                // On to the next byte that can begin a start code.
                self.at += match b[1..].iter().position(|x| *x == 0) {
                    Some(n) => n + 1,
                    None => b.len(),
                };
                continue;
            }
            let kind = b[3] & 31;
            let slice = matches!(kind, 1 | 5);
            if self.picture && (matches!(kind, 6..=9) || (slice && b[4] & 0x80 != 0)) {
                // The zero of a four-byte start code goes with it.
                let mut end = self.at;
                while end > 0 && self.buf[end - 1] == 0 {
                    end -= 1;
                }
                let end = end.max(self.at.saturating_sub(1));
                let rest = self.buf.split_off(end);
                let data = std::mem::replace(&mut self.buf, rest);
                out.push(Frame { data, key: self.key });
                self.at -= end;
                (self.picture, self.key) = (false, false);
            }
            if slice {
                self.picture = true;
                self.key |= kind == 5;
            }
            self.at += 4;
        }
        if self.buf.len() > MAX_FRAME {
            return Err("this is not H.264 with start codes (Annex B)".into());
        }
        Ok(out)
    }
}

/// Older than this, a waiting frame is late: everything up to the next keyframe goes.
const LATE: Duration = Duration::from_millis(300);
/// The player is still starting.
const STARTING: Duration = Duration::from_secs(4);
const ASK_EVERY: Duration = Duration::from_millis(500);

/// Frames on their way to the player. They are never queued for long: a decoder catches up with a
/// short burst by itself, and when it can't, the late ones go and the sender is asked for a keyframe.
#[derive(Default)]
pub(super) struct Queue {
    s: Mutex<Waiting>,
    more: Condvar,
}

#[derive(Default)]
struct Waiting {
    frames: VecDeque<(Instant, Vec<u8>)>,
    /// Nothing can be decoded until a keyframe: false only once one was taken.
    flowing: bool,
    closed: bool,
    started: Option<Instant>,
    asked: Option<Instant>,
    dropped: u64,
}

impl Queue {
    /// True when the sender should send a keyframe.
    pub fn push(&self, f: Frame) -> bool {
        self.push_at(f, Instant::now())
    }

    fn push_at(&self, f: Frame, now: Instant) -> bool {
        let mut s = self.s.lock().unwrap();
        let limit = if s.started.is_some_and(|t| now.duration_since(t) > Duration::from_secs(1)) { LATE } else { STARTING };
        if s.frames.front().is_some_and(|(t, _)| now.duration_since(*t) > limit) {
            s.dropped += s.frames.len() as u64;
            s.frames.clear();
            s.flowing = false;
        }
        if f.key {
            // What waits in front of a keyframe is not needed any more.
            s.dropped += s.frames.len() as u64;
            s.frames.clear();
            s.flowing = true;
        }
        if !s.flowing {
            s.dropped += 1;
            let ask = s.asked.is_none_or(|t| now.duration_since(t) > ASK_EVERY);
            if ask {
                s.asked = Some(now);
            }
            return ask;
        }
        let mut data = f.data;
        data.extend_from_slice(&END);
        s.frames.push_back((now, data));
        self.more.notify_one();
        false
    }

    pub fn pop(&self) -> Option<Vec<u8>> {
        let mut s = self.s.lock().unwrap();
        loop {
            if s.closed {
                return None;
            }
            if let Some((_, f)) = s.frames.pop_front() {
                return Some(f);
            }
            s = self.more.wait(s).unwrap();
        }
    }

    /// The player took a frame.
    pub fn taken(&self) {
        self.s.lock().unwrap().started.get_or_insert_with(Instant::now);
    }

    pub fn dropped(&self) -> u64 {
        self.s.lock().unwrap().dropped
    }

    pub fn close(&self) {
        self.s.lock().unwrap().closed = true;
        self.more.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPS: &[u8] = &[0, 0, 0, 1, 0x67, 1, 2, 3];
    const PPS: &[u8] = &[0, 0, 0, 1, 0x68, 4, 5];
    const IDR: &[u8] = &[0, 0, 0, 1, 0x65, 0x88, 7, 0, 0, 3, 1];
    const IDR2: &[u8] = &[0, 0, 1, 0x65, 0x40, 9, 9];
    const P: &[u8] = &[0, 0, 0, 1, 0x41, 0x9a, 1, 2, 3];

    fn cut(stream: &[u8], step: usize) -> Vec<Frame> {
        let mut c = Cutter::default();
        stream.chunks(step).flat_map(|b| c.push(b).unwrap()).collect()
    }

    #[test]
    fn frames_are_cut_the_same_however_the_bytes_arrive() {
        let first = [SPS, PPS, IDR, IDR2].concat();
        let all = [first.as_slice(), P, P, &END].concat();
        for step in 1..all.len() + 1 {
            let f = cut(&all, step);
            assert_eq!(f.len(), 3, "step {step}: {f:?}");
            assert_eq!((&f[0].data, f[0].key), (&first, true), "step {step}");
            assert_eq!((f[1].data.as_slice(), f[1].key), (P, false), "step {step}");
            assert_eq!(f[2].data, P);
        }
    }

    #[test]
    fn a_delimiter_after_a_frame_gives_it_at_once() {
        assert_eq!(cut(&[SPS, PPS, IDR].concat(), 7).len(), 0, "without one it waits for the next frame");
        assert_eq!(cut(&[SPS, PPS, IDR, &END].concat(), 7).len(), 1);
        // The delimiter then opens the next frame, which is cut all the same.
        assert_eq!(cut(&[SPS, PPS, IDR, &END, P, &END, P, &END].concat(), 3).len(), 3);
    }

    #[test]
    fn what_is_not_h264_is_refused_and_not_kept() {
        let mut c = Cutter::default();
        let junk = vec![7u8; 1 << 20];
        let err = (0..20).find_map(|_| c.push(&junk).err());
        assert!(err.unwrap().contains("not H.264"));
    }

    fn f(key: bool) -> Frame {
        Frame { data: vec![1], key }
    }

    #[test]
    fn nothing_before_the_first_keyframe_and_late_frames_go() {
        let q = Queue::default();
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        assert!(q.push_at(f(false), t), "asks for a keyframe");
        assert!(!q.push_at(f(false), ms(10)), "not at every frame");
        assert!(!q.push_at(f(true), ms(20)));
        q.s.lock().unwrap().started = Some(t);
        assert!(!q.push_at(f(false), ms(900)), "the first frames wait for the player to start");
        q.pop().unwrap();
        q.pop().unwrap();
        assert!(!q.push_at(f(false), ms(1200)));
        assert!(!q.push_at(f(false), ms(1490)), "a short burst is the decoder's to catch up with");
        assert_eq!(q.dropped(), 2);
        assert!(q.push_at(f(false), ms(1600)), "late: all of it goes, and a keyframe is asked for");
        assert_eq!((q.dropped(), q.s.lock().unwrap().frames.len()), (5, 0));
        assert!(!q.push_at(f(true), ms(1700)));
        assert_eq!(q.pop().unwrap(), [&[1u8][..], &END].concat());
        q.close();
        assert!(q.pop().is_none());
    }
}
