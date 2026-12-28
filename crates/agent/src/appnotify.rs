// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! On-device app-update notification (agent 3.57.0).
//!
//! When the hub updates an installed app it sends the agent a `winget upgrade`
//! (or `winget install`) command. This module shows the person AT the device a
//! small, always-on-top window with one progress row per app being updated — so
//! a remote admin's update doesn't look like an app restarting on its own. It
//! needs no interaction: it opens when an update starts, updates live, and closes
//! itself a few seconds after the last one finishes. A "Don't show these again"
//! checkbox suppresses it permanently (a flag in ~/.it-ai).
//!
//! It reuses the Monitor pattern: the page is served on the agent's loopback
//! server (behind a random per-window key) and shown in a small Chromium `--app`
//! window. Several updates at once share ONE window — each adds a row.
//!
//! Progress: `winget` is run captured (one exit code at the end), so a row shows
//! an indeterminate bar while it runs and a solid green/red bar when it's done.
//! The determinate `pct` path exists for a future streaming reader.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long a finished row lingers (green/red) before it's pruned.
const LINGER: Duration = Duration::from_secs(4);
/// Fixed window size; the rows area scrolls if there are more than fit.
const WIN_W: u32 = 380;
const WIN_H: u32 = 300;

#[derive(Clone, Copy, PartialEq)]
enum St {
    Run,
    Ok,
    Err,
}

struct Job {
    id: String,
    name: String,
    st: St,
    phase: String,
    pct: Option<u8>,
    done: Option<Instant>,
}

struct Notifier {
    jobs: Vec<Job>,
    key: String,
    child: Option<std::process::Child>,
    /// Cached mute flag (read from disk once); None until first checked.
    muted: Option<bool>,
}

fn state() -> &'static Mutex<Notifier> {
    static S: OnceLock<Mutex<Notifier>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(Notifier { jobs: Vec::new(), key: String::new(), child: None, muted: None }))
}

fn mute_path() -> std::path::PathBuf {
    std::path::Path::new(&crate::persistence::home()).join(".it-ai").join("no-app-toast")
}

fn muted(n: &mut Notifier) -> bool {
    if let Some(m) = n.muted {
        return m;
    }
    let m = mute_path().exists();
    n.muted = Some(m);
    m
}

/// Persist (or clear) the "don't show again" preference. Posted from the page.
pub fn set_muted(on: bool) {
    let mut n = state().lock().unwrap();
    if on {
        if let Some(dir) = mute_path().parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(mute_path(), b"1");
        // Muting also dismisses whatever is on screen now.
        n.jobs.clear();
        close_window(&mut n);
    } else {
        let _ = std::fs::remove_file(mute_path());
    }
    n.muted = Some(on);
}

/// If `cmd` is a winget app update/install, start a notification row for it and
/// return a guard whose `finish` (or drop) marks the row done. `None` for any
/// other command, when muted, or when the loopback server isn't up.
pub fn maybe_begin(cmd: &str) -> Option<Guard> {
    let (id, name) = parse_winget_update(cmd)?;
    let mut n = state().lock().unwrap();
    if muted(&mut n) || crate::http::loopback_port() == 0 {
        return None;
    }
    // Replace any stale row with the same id (a re-run).
    n.jobs.retain(|j| j.id != id);
    n.jobs.push(Job { id: id.clone(), name, st: St::Run, phase: "Updating\u{2026}".into(), pct: None, done: None });
    ensure_window(&mut n);
    Some(Guard { id, finished: false })
}

/// Mark a row finished. Kept on screen (green/ok, red/err) until `state_json`
/// prunes it after `LINGER`.
fn finish(id: &str, ok: bool) {
    let mut n = state().lock().unwrap();
    if let Some(j) = n.jobs.iter_mut().find(|j| j.id == id) {
        j.st = if ok { St::Ok } else { St::Err };
        j.phase = if ok { "Updated".into() } else { "Failed \u{2014} see the Console".into() };
        j.pct = if ok { Some(100) } else { None };
        j.done = Some(Instant::now());
    }
}

/// The handle an in-flight update holds; dropping it without `finish` counts the
/// update as failed (e.g. the command couldn't be spawned).
pub struct Guard {
    id: String,
    finished: bool,
}

impl Guard {
    pub fn finish(mut self, ok: bool) {
        finish(&self.id, ok);
        self.finished = true;
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if !self.finished {
            finish(&self.id, false);
        }
    }
}

/// `/notify/state` body: prune finished rows past their linger, close the window
/// when nothing is left, and return the rows as JSON. `None` if the key is wrong.
pub fn state_json(key: &str) -> Option<String> {
    let mut n = state().lock().unwrap();
    if n.key.is_empty() || !ct_eq(key, &n.key) {
        return None;
    }
    n.jobs.retain(|j| j.done.map(|t| t.elapsed() < LINGER).unwrap_or(true));
    if n.jobs.is_empty() {
        close_window(&mut n);
        return Some(r#"{"jobs":[],"close":true}"#.to_string());
    }
    let rows: Vec<serde_json::Value> = n
        .jobs
        .iter()
        .map(|j| {
            let status = match j.st {
                St::Run => {
                    if j.pct.is_some() {
                        "pct"
                    } else {
                        "run"
                    }
                }
                St::Ok => "ok",
                St::Err => "err",
            };
            serde_json::json!({"id": j.id, "name": j.name, "status": status, "phase": j.phase, "pct": j.pct})
        })
        .collect();
    Some(serde_json::json!({"jobs": rows}).to_string())
}

// ── window ────────────────────────────────────────────────────────────────────

fn ensure_window(n: &mut Notifier) {
    // Alive and already showing: the running page will poll in the same key and
    // pick up the new row — several updates share one window.
    let alive = n.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)));
    if alive {
        return;
    }
    let port = crate::http::loopback_port();
    if port == 0 {
        return;
    }
    let key = match it_ai_crypto::random_bytes::<16>() {
        Ok(b) => b.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        Err(_) => return,
    };
    let url = format!("http://127.0.0.1:{port}/notify/view?k={key}");
    if let Some(child) = spawn_window(&url) {
        n.child = Some(child);
        n.key = key;
    }
}

fn close_window(n: &mut Notifier) {
    if let Some(mut c) = n.child.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    n.key.clear();
}

/// A small, borderless Chromium `--app` window. Mirrors Monitor's launcher but
/// sized rather than kiosk. Returns the browser child, or None if none launched.
fn spawn_window(url: &str) -> Option<std::process::Child> {
    let corner = corner_position();
    for (exe, base) in window_candidates() {
        let mut args = base;
        args.push(format!("--window-size={WIN_W},{WIN_H}"));
        if let Some((x, y)) = corner {
            args.push(format!("--window-position={x},{y}"));
        }
        args.push("--no-first-run".into());
        args.push("--no-default-browser-check".into());
        args.push(format!("--app={url}"));
        let mut c = std::process::Command::new(&exe);
        c.args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        if let Ok(child) = c.spawn() {
            return Some(child);
        }
    }
    None
}

/// Top-left point to place the window so it sits at the bottom-right of the
/// primary monitor's work area (above the taskbar), with a small margin. Chrome
/// clamps the window on-screen, so an approximate point on a scaled display is
/// fine. `None` (centered) when the work area can't be read or off Windows.
#[cfg(windows)]
fn corner_position() -> Option<(i32, i32)> {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA};
    let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    let ok = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut r as *mut RECT).cast(), 0) };
    if ok == 0 || r.right <= r.left || r.bottom <= r.top {
        return None;
    }
    let margin = 16i32;
    let x = (r.right - WIN_W as i32 - margin).max(r.left);
    let y = (r.bottom - WIN_H as i32 - margin).max(r.top);
    Some((x, y))
}

#[cfg(not(windows))]
fn corner_position() -> Option<(i32, i32)> {
    None
}

/// Chromium-family browsers that take `--app=URL`. Windows (Edge, then Chrome)
/// first, since app updates are a winget/Windows path; a few PATH names otherwise.
fn window_candidates() -> Vec<(String, Vec<String>)> {
    let mut v: Vec<(String, Vec<String>)> = Vec::new();
    #[cfg(windows)]
    {
        for var in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(var) {
                v.push((format!("{base}\\Microsoft\\Edge\\Application\\msedge.exe"), Vec::new()));
                v.push((format!("{base}\\Google\\Chrome\\Application\\chrome.exe"), Vec::new()));
            }
        }
    }
    for name in ["google-chrome", "chromium", "chromium-browser", "microsoft-edge"] {
        v.push((name.to_string(), Vec::new()));
    }
    v
}

// ── parsing ───────────────────────────────────────────────────────────────────

/// `(id, display name)` when `cmd` is a winget update/install of a specific app
/// (or all apps); `None` for a bare `winget upgrade` listing or any other command.
fn parse_winget_update(cmd: &str) -> Option<(String, String)> {
    let toks: Vec<&str> = cmd.split_whitespace().collect();
    if !toks.first().is_some_and(|s| s.eq_ignore_ascii_case("winget")) {
        return None;
    }
    let sub = toks.get(1)?.to_ascii_lowercase();
    if !(sub == "upgrade" || sub == "update" || sub == "install") {
        return None;
    }
    if toks.iter().any(|t| t.eq_ignore_ascii_case("--all")) {
        return Some(("--all".into(), "All apps".into()));
    }
    // `--id <value>` (value is the next non-flag token).
    if let Some(p) = toks.iter().position(|t| t.eq_ignore_ascii_case("--id")) {
        if let Some(val) = toks[p + 1..].iter().find(|t| !t.starts_with('-')) {
            let id = val.trim_matches('"').to_string();
            return Some((id.clone(), pretty(&id)));
        }
    }
    // Positional target: first non-flag token after the subcommand.
    if let Some(val) = toks[2..].iter().find(|t| !t.starts_with('-')) {
        let id = val.trim_matches('"').to_string();
        return Some((id.clone(), pretty(&id)));
    }
    None
}

/// A rough friendly name from a package id: "Zoom.Zoom.EXE" → "Zoom",
/// "Git.Git" → "Git". Falls back to the id itself.
fn pretty(id: &str) -> String {
    id.split('.').next().filter(|s| !s.is_empty()).unwrap_or(id).to_string()
}

/// Whether `key` matches the live window's key (gates the mute POST).
pub fn valid_key(key: &str) -> bool {
    let n = state().lock().unwrap();
    !n.key.is_empty() && ct_eq(key, &n.key)
}

/// Constant-time string compare for the loopback key (same as Monitor's).
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The notification page: polls `/notify/state?k=` and draws one row per update.
pub const PAGE: &str = r##"<!doctype html><html><head><meta charset="utf-8"><title>IT-AI app updates</title>
<style>
*{box-sizing:border-box}
html,body{margin:0;height:100%;background:transparent;color:#e6e9f2;font:13px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-user-select:none;user-select:none}
#card{position:fixed;inset:6px;background:#121722;border:1px solid #232a38;border-radius:12px;box-shadow:0 10px 34px rgba(0,0,0,.5);display:flex;flex-direction:column;overflow:hidden}
.hd{display:flex;align-items:center;gap:8px;padding:11px 13px 9px;border-bottom:1px solid #1d2432}
.hd .ic{width:16px;height:16px;flex:0 0 auto;color:#8fb3ff}
.hd h1{font-size:13px;font-weight:650;margin:0}
.hd .ct{margin-left:auto;font-size:11px;color:#8a93a6;background:#1b2740;border-radius:999px;padding:1px 8px}
.rows{padding:6px 7px;overflow-y:auto;flex:1 1 auto}
.row{padding:8px 7px 9px;border-radius:9px}
.row+.row{margin-top:2px}
.r1{display:flex;align-items:baseline;gap:8px}
.nm{font-weight:600;color:#f1f3f8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.st{margin-left:auto;font-size:11px;color:#9aa3b5;white-space:nowrap}
.st.ok{color:#7fd6a4}.st.err{color:#f2a0a0}
.bar{position:relative;height:6px;margin-top:8px;border-radius:999px;background:#1c2432;overflow:hidden}
.bar>i{position:absolute;inset:0;border-radius:999px}
.bar.run>i{width:38%;background:linear-gradient(90deg,#3b5bdb,#5c7cfa);animation:ind 1.15s ease-in-out infinite}
.bar.pct>i{background:linear-gradient(90deg,#3b5bdb,#5c7cfa);transition:width .35s ease}
.bar.ok>i{inset:0;background:#2f9e68}
.bar.err>i{inset:0;background:#b4443f}
@keyframes ind{0%{left:-40%}100%{left:100%}}
.ft{display:flex;align-items:center;gap:7px;padding:8px 13px;border-top:1px solid #1d2432;color:#8a93a6;font-size:11.5px}
.ft input{accent-color:#5c7cfa}.ft label{cursor:pointer}
</style></head><body>
<div id="card">
  <div class="hd">
    <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m8 11 4 4 4-4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>
    <h1>Updating apps</h1><span class="ct" id="ct"></span>
  </div>
  <div class="rows" id="rows"></div>
  <div class="ft"><input type="checkbox" id="mute"><label for="mute">Don't show these again</label></div>
</div>
<script>
var K=(new URLSearchParams(location.search)).get('k')||'';
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
function render(d){
  var js=d.jobs||[];
  document.getElementById('ct').textContent=js.length?(js.length+(js.length===1?' app':' apps')):'';
  document.getElementById('rows').innerHTML=js.map(function(j){
    var stcls=(j.status==='ok'?'ok':j.status==='err'?'err':'');
    var fill=(j.status==='pct')?('style="width:'+Math.max(3,Math.min(100,j.pct||0))+'%"'):'';
    return '<div class="row"><div class="r1"><span class="nm">'+esc(j.name)+'</span>'+
           '<span class="st '+stcls+'">'+esc(j.phase)+(j.status==='pct'&&j.pct!=null?(' '+j.pct+'%'):'')+'</span></div>'+
           '<div class="bar '+esc(j.status)+'"><i '+fill+'></i></div></div>';
  }).join('');
}
document.getElementById('mute').addEventListener('change',function(){
  fetch('/notify/mute?k='+encodeURIComponent(K)+'&on='+(this.checked?1:0),{method:'POST'});
});
function poll(){
  fetch('/notify/state?k='+encodeURIComponent(K)).then(function(r){return r.ok?r.json():null;}).then(function(d){
    if(!d){return;}
    if(d.close){try{window.close();}catch(e){}return;}
    render(d);
  }).catch(function(){});
}
poll();setInterval(poll,600);
</script>
</body></html>"##;
