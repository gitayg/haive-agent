// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Clipboard for the live view (agent 3.42.0): read and write the desktop's
//! clipboard (text, or a list of files), and receive a file from the viewer into
//! the signed-in user's Downloads folder, placed on the clipboard so it pastes
//! straight into a folder or a chat.
//!
//!   GET  /clipboard              → {"ok", "text"?, "truncated"?, "files":[{path,name,size,dir}]}
//!   POST /clipboard              ← {"text": "..."} or {"files": ["/abs/path", ...]}
//!   POST /clipboard/file?name=N  ← the file's bytes → {"ok", "saved", "clipboard", "clipboard_error"?}
//!
//! The clipboard belongs to the interactive desktop. A Windows service (SYSTEM in
//! session 0) has none, so there the read and write go to the SYSTEM helper in the
//! console session, the same one that injects input; the file is written by the
//! service itself, into the console user's own profile.
//!
//! One thread owns the clipboard handle for the agent's lifetime: on X11 the
//! clipboard's content lives only as long as its owner, so a handle dropped after
//! a write would take the pasted text with it.
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde_json::{json, Value};

/// The most text sent or received in one go.
pub const MAX_TEXT: usize = 1 << 20;
/// The largest file the live view sends straight to the desktop. Bigger files go
/// through the Files browser (or push_file), which streams to disk.
pub const MAX_FILE: usize = 100 << 20;
/// The most files one write may put on the clipboard.
const MAX_FILES: usize = 64;

#[derive(Debug)]
enum Job {
    Get,
    SetText(String),
    SetFiles(Vec<PathBuf>),
}

type Reply = Result<Value, String>;
type Queue = mpsc::Sender<(Job, mpsc::Sender<Reply>)>;

fn queue() -> &'static Mutex<Queue> {
    static Q: OnceLock<Mutex<Queue>> = OnceLock::new();
    Q.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<(Job, mpsc::Sender<Reply>)>();
        std::thread::Builder::new()
            .name("clipboard".into())
            .spawn(move || worker(rx))
            .expect("clipboard thread");
        Mutex::new(tx)
    })
}

fn worker(rx: mpsc::Receiver<(Job, mpsc::Sender<Reply>)>) {
    let mut cb: Option<arboard::Clipboard> = None;
    while let Ok((job, reply)) = rx.recv() {
        // The desktop may not exist yet (nobody signed in) and appear later, so a
        // failed open is retried on the next request rather than remembered.
        if cb.is_none() {
            match arboard::Clipboard::new() {
                Ok(c) => cb = Some(c),
                Err(e) => {
                    let _ = reply.send(Err(format!("no desktop clipboard on this device: {e}")));
                    continue;
                }
            }
        }
        let c = cb.as_mut().expect("opened above");
        let _ = crate::securedesk::follow_input_desktop();
        let out = match job {
            Job::Get => Ok(read(c)),
            Job::SetText(t) => c.set_text(t).map(|_| json!({"ok": true})).map_err(|e| format!("could not set the clipboard: {e}")),
            Job::SetFiles(f) => c.set().file_list(&f).map(|_| json!({"ok": true})).map_err(|e| format!("could not put the files on the clipboard: {e}")),
        };
        let _ = reply.send(out);
    }
}

fn read(c: &mut arboard::Clipboard) -> Value {
    let mut v = json!({"ok": true, "files": []});
    if let Ok(paths) = c.get().file_list() {
        v["files"] = Value::Array(paths.iter().take(MAX_FILES).map(|p| file_entry(p)).collect());
    }
    if let Ok(t) = c.get_text() {
        let (t, cut) = clip_text(t);
        v["text"] = json!(t);
        if cut {
            v["truncated"] = json!(true);
        }
    }
    v
}

fn file_entry(p: &Path) -> Value {
    let md = std::fs::metadata(p).ok();
    json!({
        "path": p.to_string_lossy(),
        "name": p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        "size": md.as_ref().map(|m| m.len()).unwrap_or(0),
        "dir": md.map(|m| m.is_dir()).unwrap_or(false),
    })
}

/// At most MAX_TEXT bytes, cut on a character boundary.
fn clip_text(mut t: String) -> (String, bool) {
    if t.len() <= MAX_TEXT {
        return (t, false);
    }
    let mut n = MAX_TEXT;
    while !t.is_char_boundary(n) {
        n -= 1;
    }
    t.truncate(n);
    (t, true)
}

fn run(job: Job) -> Reply {
    let (tx, rx) = mpsc::channel();
    queue().lock().unwrap_or_else(|e| e.into_inner()).send((job, tx)).map_err(|_| "clipboard thread is gone".to_string())?;
    rx.recv_timeout(Duration::from_secs(5)).map_err(|_| "the clipboard did not answer".to_string())?
}

/// What a write asks for, checked before anything touches the clipboard.
fn parse_set(body: &[u8]) -> Result<Job, String> {
    let v: Value = serde_json::from_slice(body).map_err(|_| "expected JSON: {\"text\": ...} or {\"files\": [...]}".to_string())?;
    if let Some(t) = v.get("text").and_then(|t| t.as_str()) {
        if t.len() > MAX_TEXT {
            return Err(format!("text is over {} KB", MAX_TEXT / 1024));
        }
        return Ok(Job::SetText(t.to_string()));
    }
    if let Some(a) = v.get("files").and_then(|f| f.as_array()) {
        let files: Vec<PathBuf> = a.iter().filter_map(|p| p.as_str()).map(PathBuf::from).collect();
        if files.is_empty() || files.len() > MAX_FILES {
            return Err(format!("give 1 to {MAX_FILES} files"));
        }
        if let Some(p) = files.iter().find(|p| !p.is_absolute() || !p.exists()) {
            return Err(format!("no such file: {}", p.display()));
        }
        return Ok(Job::SetFiles(files));
    }
    Err("give \"text\" or \"files\"".into())
}

/// The reply for a job run here, in this process.
pub fn local(job_body: Option<&[u8]>) -> (u16, Value) {
    let job = match job_body {
        None => Job::Get,
        Some(b) => match parse_set(b) {
            Ok(j) => j,
            Err(e) => return (400, json!({"ok": false, "error": e})),
        },
    };
    match run(job) {
        Ok(v) => (200, v),
        Err(e) => (503, json!({"ok": false, "error": e})),
    }
}

/// GET /clipboard.
pub fn get_ep() -> (u16, Value) {
    #[cfg(windows)]
    if crate::winsession::is_session0() {
        return crate::winsession::forward_clipboard("GET", b"");
    }
    local(None)
}

/// POST /clipboard.
pub fn set_ep(body: &[u8]) -> (u16, Value) {
    if let Err(e) = parse_set(body) {
        return (400, json!({"ok": false, "error": e}));
    }
    #[cfg(windows)]
    if crate::winsession::is_session0() {
        return crate::winsession::forward_clipboard("POST", body);
    }
    local(Some(body))
}

/// POST /clipboard/file: save into the user's Downloads under a name that takes
/// nothing already there, then put it on the clipboard.
pub fn file_ep(name: &str, data: &[u8]) -> (u16, Value) {
    if data.len() > MAX_FILE {
        return (413, json!({"ok": false, "error": format!("over {} MB: use the Files browser", MAX_FILE >> 20)}));
    }
    let dir = match downloads_dir() {
        Ok(d) => d,
        Err(e) => return (500, json!({"ok": false, "error": e})),
    };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return (500, json!({"ok": false, "error": format!("{}: {e}", dir.display())}));
    }
    let dest = free_name(&dir, &safe_name(name));
    if let Err(e) = std::fs::write(&dest, data) {
        return (500, json!({"ok": false, "error": format!("{}: {e}", dest.display())}));
    }
    let set = json!({"files": [dest.to_string_lossy()]}).to_string();
    let (st, v) = set_ep(set.as_bytes());
    let mut out = json!({"ok": true, "saved": dest.to_string_lossy(), "size": data.len(), "clipboard": st == 200});
    if st != 200 {
        out["clipboard_error"] = v.get("error").cloned().unwrap_or(json!("clipboard unavailable"));
    }
    (200, out)
}

/// A plain file name: the last path component, without characters Windows
/// refuses, control characters or leading dots; "file" when nothing is left.
pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut s: String = base
        .chars()
        .map(|c| if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') { '_' } else { c })
        .collect();
    s = s.trim().trim_start_matches('.').trim_end_matches(['.', ' ']).to_string();
    if s.chars().count() > 180 {
        s = s.chars().rev().take(180).collect::<Vec<_>>().into_iter().rev().collect();
    }
    if s.is_empty() {
        "file".into()
    } else {
        s
    }
}

/// `dir/name`, or `dir/stem (2).ext`, `(3)`… if that is taken.
pub fn free_name(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..10_000).map(|n| dir.join(format!("{stem} ({n}){ext}"))).find(|p| !p.exists()).unwrap_or(first)
}

/// Where a received file goes: the signed-in user's Downloads.
fn downloads_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    if crate::winsession::is_session0() {
        return crate::winsession::console_profile().map(|p| p.join("Downloads"));
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).filter(|p| p.is_dir());
    Ok(home.unwrap_or_else(|| crate::agenthome::get().to_path_buf()).join("Downloads"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_made_safe() {
        assert_eq!(safe_name("report.pdf"), "report.pdf");
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("C:\\Users\\a\\x.txt"), "x.txt");
        assert_eq!(safe_name("a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name("trail. "), "trail");
        assert_eq!(safe_name(""), "file");
        assert_eq!(safe_name(".."), "file");
        assert_eq!(safe_name(&"y".repeat(300)).len(), 180);
    }

    #[test]
    fn a_taken_name_gets_a_number() {
        let d = std::env::temp_dir().join(format!("itai-clip-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(free_name(&d, "a.txt"), d.join("a.txt"));
        std::fs::write(d.join("a.txt"), b"1").unwrap();
        assert_eq!(free_name(&d, "a.txt"), d.join("a (2).txt"));
        std::fs::write(d.join("a (2).txt"), b"1").unwrap();
        assert_eq!(free_name(&d, "a.txt"), d.join("a (3).txt"));
        std::fs::write(d.join("noext"), b"1").unwrap();
        assert_eq!(free_name(&d, "noext"), d.join("noext (2)"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn writes_are_checked_first() {
        assert!(matches!(parse_set(br#"{"text":"hi"}"#), Ok(Job::SetText(t)) if t == "hi"));
        assert!(parse_set(b"nope").is_err());
        assert!(parse_set(br#"{"files":[]}"#).is_err());
        assert!(parse_set(br#"{"files":["relative.txt"]}"#).is_err());
        let missing = std::env::temp_dir().join("itai-clip-missing-file");
        let body = json!({"files": [missing.to_string_lossy()]}).to_string();
        assert!(parse_set(body.as_bytes()).unwrap_err().contains("no such file"));
        let big = json!({"text": "x".repeat(MAX_TEXT + 1)}).to_string();
        assert!(parse_set(big.as_bytes()).is_err());
    }

    #[test]
    fn long_text_is_cut_on_a_char_boundary() {
        let (t, cut) = clip_text("é".repeat(MAX_TEXT));
        assert!(cut && t.len() <= MAX_TEXT && t.chars().all(|c| c == 'é'));
        assert_eq!(clip_text("ok".into()), ("ok".into(), false));
    }

    #[test]
    fn oversize_file_is_refused_before_writing() {
        let (st, v) = file_ep("big.bin", &vec![0u8; MAX_FILE + 1]);
        assert_eq!(st, 413);
        assert!(v["error"].as_str().unwrap().contains("Files browser"));
    }
}
