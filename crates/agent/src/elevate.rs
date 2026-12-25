// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Make an agent that runs as an ordinary user the root service (agent 3.48.0, hub 3.76.0,
//! Linux): an operator types an account and its password in the dashboard, nobody is needed at
//! the device.
//!
//!   GET  /elevate   whether it can, and a one-time key to seal the password to
//!   POST /elevate   {kid, pk, iv, ct}; inside `ct`: {account, password}
//!
//! The device's own `sudo` or `su` checks the password and applies its own rules (sudoers, PAM,
//! lockout, its log); nothing here gets around them. The password is handed over on an input only
//! that program reads: not on a command line, in an environment, a file or a log.
//!
//! What runs as root is this binary's `--root-setup` (`setup.rs`). It installs the service beside
//! the running agent and waits for the hub to answer it. Only then does this agent turn off its
//! own autostart and exit; otherwise root setup undoes everything and this agent carries on.
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

mod setup;
pub use setup::{hub_answered, main as root_setup};

const INFO: &[u8] = b"itai/elevate/1";
const KEY_LIFE: Duration = Duration::from_secs(300);
/// How long sudo or su may take to accept the password (PAM delays a wrong one).
const AUTH: Duration = Duration::from_secs(40);
/// Wrong passwords accepted in `WINDOW`: the account's own lockout must not be used up from here.
const TRIES: usize = 3;
const WINDOW: Duration = Duration::from_secs(900);
/// What root setup prints: started, done, or why not.
const STARTED: &str = "ITAI-SETUP started";
const DONE: &str = "ITAI-SETUP done";
const FAILED: &str = "ITAI-SETUP failed: ";
/// Ctrl-C, and end of input where a Ctrl-C reaches nobody (`su -c` leaves its terminal).
const CANCEL: &[u8] = b"\x03\x04";
const SUDO_PROMPT: &str = "ITAI-PASSWORD:";

struct Key {
    id: String,
    key: it_ai_crypto::browserbox::OneTime,
    born: Instant,
}
static KEY: Mutex<Option<Key>> = Mutex::new(None);
static BUSY: AtomicBool = AtomicBool::new(false);
static WRONG: Mutex<Vec<Instant>> = Mutex::new(Vec::new());
static LAST_FAILURE: Mutex<Option<(u64, String)>> = Mutex::new(None);

pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// For the hello: whether this agent is root, and why the last try after an accepted password
/// did not work.
pub fn report() -> Option<Value> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let f = LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Some(json!({"root": is_root(), "can": cannot().is_none(), "failed": f.map(|(at, e)| json!({"at": at, "error": e})), "busy": BUSY.load(Ordering::Relaxed)}))
}

/// Why this device cannot do it at all.
fn cannot() -> Option<&'static str> {
    if cfg!(windows) {
        return Some("Windows asks for consent on the device's own screen before an agent can become administrator, so it cannot be done from here: run the install command there as administrator");
    }
    if !cfg!(target_os = "linux") {
        return Some("this is only available on Linux so far: run the install command with sudo and --install");
    }
    if is_root() {
        return Some("this agent already runs as root");
    }
    if !std::path::Path::new("/run/systemd/system").is_dir() {
        return Some("this device does not use systemd, which the root service needs");
    }
    if crate::persistence::service_entry().is_some_and(|p| p.exists()) {
        return Some("a root service of this agent is already installed on this device");
    }
    if crate::gov::strict() {
        return Some("this device is under strict governance: turn that off for it first");
    }
    None
}

fn me() -> String {
    #[cfg(unix)]
    {
        let p = unsafe { libc::getpwuid(libc::geteuid()) };
        if !p.is_null() {
            return unsafe { std::ffi::CStr::from_ptr((*p).pw_name) }.to_string_lossy().into_owned();
        }
    }
    std::env::var("USER").unwrap_or_default()
}

pub fn get_ep() -> (Value, u16) {
    if let Some(e) = cannot() {
        return (json!({"ok": false, "error": e}), 409);
    }
    let Some(key) = it_ai_crypto::browserbox::OneTime::new() else { return (json!({"ok": false, "error": "could not make a key"}), 500) };
    let id = it_ai_crypto::random_bytes::<12>().map(|b| it_ai_crypto::hex(&b)).unwrap_or_default();
    let v = json!({"ok": true, "user": me(), "kid": id, "key": it_ai_crypto::hex(key.public())});
    *KEY.lock().unwrap_or_else(|e| e.into_inner()) = Some(Key { id, key, born: Instant::now() });
    (v, 200)
}

/// Overwritten when dropped.
struct Secret(String);
impl Drop for Secret {
    fn drop(&mut self) {
        let mut b = std::mem::take(&mut self.0).into_bytes();
        b.iter_mut().for_each(|x| *x = 0);
        std::hint::black_box(&b);
    }
}

fn unhex(v: &Value) -> Option<Vec<u8>> {
    let s = v.as_str()?;
    if s.len() % 2 != 0 || s.len() > 8192 || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn account_ok(a: &str) -> bool {
    !a.is_empty() && a.len() <= 128 && !a.starts_with('-') && a.chars().all(|c| c.is_alphanumeric() || "._-@\\".contains(c))
}

/// The account and password in a request, or what is wrong with it.
fn unseal(v: &Value) -> Result<(String, Secret), &'static str> {
    let k = KEY.lock().unwrap_or_else(|e| e.into_inner()).take();
    let k = k.filter(|k| k.born.elapsed() < KEY_LIFE && v["kid"] == k.id.as_str()).ok_or("this form has expired: open it again")?;
    let (pk, iv, ct) = (unhex(&v["pk"]), unhex(&v["iv"]), unhex(&v["ct"]));
    let plain = pk.zip(iv).zip(ct).and_then(|((pk, iv), ct)| k.key.open(&pk, INFO, &iv, &ct)).ok_or("the password did not arrive intact: open the form again")?;
    let mut p: Value = serde_json::from_slice(&plain).map_err(|_| "bad request")?;
    let account = p["account"].as_str().unwrap_or("").trim().to_string();
    let Value::String(pw) = p["password"].take() else { return Err("no password") };
    let pw = Secret(pw);
    if !account_ok(&account) {
        return Err("that is not an account name");
    }
    if pw.0.is_empty() || pw.0.len() > 1024 || pw.0.contains(['\n', '\r', '\0', '\u{3}', '\u{4}']) {
        return Err("that password is empty or has a character that cannot be typed at a prompt");
    }
    Ok((account, pw))
}

pub fn post_ep(body: &str) -> (Value, u16) {
    let no = |e: &str, code: u16| (json!({"ok": false, "error": e}), code);
    if let Some(e) = cannot() {
        return no(e, 409);
    }
    let (account, pw) = match unseal(&serde_json::from_str(body).unwrap_or_default()) {
        Ok(x) => x,
        Err(e) => return no(e, 400),
    };
    {
        let mut w = WRONG.lock().unwrap_or_else(|e| e.into_inner());
        w.retain(|t| t.elapsed() < WINDOW);
        if w.len() >= TRIES {
            return no("three wrong passwords: wait 15 minutes, so the account is not locked", 429);
        }
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return no("this is already being done on this device", 409);
    }
    let (tx, rx) = mpsc::channel();
    let who = account.clone();
    std::thread::spawn(move || {
        // An update would replace this process halfway.
        let slot = crate::updatelock::try_begin();
        let r = match &slot {
            None => Err("the agent is updating; try again in a minute".to_string()),
            Some(_) => attempt(&who, pw, &tx),
        };
        match r {
            Ok(()) => {
                println!("elevate: the root service has taken over; this agent exits");
                crate::persistence::drop_user_autostart();
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("elevate: {e}");
                let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                *LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = Some((at, e.clone()));
                BUSY.store(false, Ordering::SeqCst);
                let _ = tx.send(Err(e));
            }
        }
    });
    match rx.recv() {
        Ok(Ok(())) => {
            *LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = None;
            (json!({"ok": true, "state": "starting", "account": account}), 200)
        }
        Ok(Err(e)) => (json!({"ok": false, "error": e, "account": account}), 403),
        Err(_) => no("it stopped unexpectedly", 500),
    }
}

/// Run root setup as root through sudo or su. `tx` hears once the password was accepted and
/// setup began; the result is how it ended.
fn attempt(account: &str, pw: Secret, tx: &mpsc::Sender<Result<(), String>>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot tell which program this is: {e}"))?;
    let mut setup = vec![exe.to_string_lossy().into_owned(), "--root-setup".into(), crate::persistence::home()];
    setup.extend(crate::persist_args());
    let mut c = run(account, &setup)?;
    let (ltx, lrx) = mpsc::channel::<Vec<u8>>();
    let mut out = c.reader;
    std::thread::spawn(move || {
        let mut b = [0u8; 1024];
        while let Ok(n) = out.read(&mut b) {
            if n == 0 || ltx.send(b[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let (mut text, mut started, mut cancelled, mut answered) = (String::new(), false, false, 0usize);
    let mut until = Instant::now() + AUTH;
    loop {
        match lrx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(b) => text.push_str(&String::from_utf8_lossy(&b)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Not ours to kill, it runs as root: its prompt is cancelled instead.
                let _ = c.writer.write_all(CANCEL).and_then(|_| c.writer.flush());
                return Err(if started { "the root service did not finish starting".into() } else { "the device did not accept or refuse the password in time".into() });
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = c.child.wait();
                if started {
                    return Err(said(&text, FAILED).unwrap_or_else(|| "root setup stopped before it finished".into()));
                }
                let (e, wrong) = refusal(&text, &pw.0, account);
                if wrong {
                    WRONG.lock().unwrap_or_else(|e| e.into_inner()).push(Instant::now());
                }
                return Err(e);
            }
        }
        // sudo asks again after a wrong password; one try is all that was asked for.
        if !started && !cancelled && text.to_lowercase().contains("try again") {
            cancelled = true;
            let _ = c.writer.write_all(CANCEL).and_then(|_| c.writer.flush());
            continue;
        }
        // One answer per prompt, and none after setup began.
        if !started && !cancelled && answered < c.prompts.len() && text.contains(c.prompts[answered]) {
            answered += 1;
            text.clear();
            let _ = c.writer.write_all(pw.0.as_bytes()).and_then(|_| c.writer.write_all(b"\n")).and_then(|_| c.writer.flush());
        }
        if !started && text.contains(STARTED) {
            started = true;
            until = Instant::now() + setup::TRIAL + Duration::from_secs(60);
            let _ = tx.send(Ok(()));
        }
        if text.contains(DONE) {
            return Ok(());
        }
        if let Some(e) = said(&text, FAILED) {
            let _ = c.child.wait();
            return Err(e);
        }
    }
}

/// The rest of the line after `mark`, once the line is whole.
fn said(text: &str, mark: &str) -> Option<String> {
    let rest = &text[text.find(mark)? + mark.len()..];
    rest.find('\n').map(|i| rest[..i].trim().to_string())
}

/// What sudo or su said, for the person who typed the password. True: it was wrong.
fn refusal(text: &str, pw: &str, account: &str) -> (String, bool) {
    let low = text.to_lowercase();
    let has = |l: &[&str]| l.iter().any(|x| low.contains(x));
    if has(&["not in the sudoers", "not allowed to", "may not run sudo"]) {
        return (format!("{account}'s password is right, but that account may not use sudo on this device"), false);
    }
    if has(&["account is locked", "account locked", "temporarily locked"]) {
        return (format!("the device says {account} is locked"), false);
    }
    if has(&["does not exist", "no passwd entry", "unknown user", "user not found"]) {
        return (format!("there is no account {account} on this device"), false);
    }
    if has(&["incorrect password", "sorry, try again", "authentication failure", "no password was provided", "a password is required"]) {
        return ("wrong password, or that account cannot sign in with one (root often has none: use an account that can use sudo)".into(), true);
    }
    let line = text.replace(pw, "…").lines().map(str::trim).filter(|l| !l.is_empty()).next_back().unwrap_or("no reason given").chars().take(200).collect::<String>();
    (format!("the device refused: {line}"), false)
}

/// One word for `sh`, whatever is in it.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

struct Running {
    child: Box<dyn portable_pty::Child + Send + Sync>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    prompts: &'static [&'static str],
    _pty: Box<dyn portable_pty::MasterPty + Send>,
}

/// `cmd` as root: sudo for the agent's own account, su for root, su then sudo for another.
/// On a terminal of its own, because su insists on one.
fn run(account: &str, cmd: &[String]) -> Result<Running, String> {
    use portable_pty::{native_pty_system, CommandBuilder, PtySize};
    const SUDO: [&str; 4] = ["-k", "-p", SUDO_PROMPT, "--"];
    let quoted = |l: &[String]| l.iter().map(|a| sh_quote(a)).collect::<Vec<_>>().join(" ");
    let with_sudo: Vec<String> = std::iter::once("sudo").chain(SUDO).map(String::from).chain(cmd.iter().cloned()).collect();
    let (argv, prompts): (Vec<String>, &'static [&'static str]) = match account {
        a if a == me() => (with_sudo, &[SUDO_PROMPT]),
        "root" => (vec!["su".into(), "root".into(), "-c".into(), quoted(cmd)], &["assword"]),
        // -S: what su starts has no terminal to ask on, only the input it was given.
        a => (vec!["su".into(), a.into(), "-c".into(), format!("sudo -S {}", quoted(&with_sudo[1..]))], &["assword", SUDO_PROMPT]),
    };
    let pair = native_pty_system().openpty(PtySize { rows: 30, cols: 400, pixel_width: 0, pixel_height: 0 }).map_err(|e| format!("no terminal: {e}"))?;
    let mut b = CommandBuilder::new(&argv[0]);
    b.args(&argv[1..]);
    b.env("LC_ALL", "C");
    b.env("LANGUAGE", "C");
    b.env_remove(crate::relaycred::ENV_TOKEN);
    b.cwd("/");
    let child = pair.slave.spawn_command(b).map_err(|_| format!("this device has no {}", argv[0]))?;
    drop(pair.slave);
    let reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
    let writer = pair.master.take_writer().map_err(|e| e.to_string())?;
    Ok(Running { child, reader, writer, prompts, _pty: pair.master })
}

#[cfg(test)]
mod tests;
