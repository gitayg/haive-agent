// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! `--extra-screen-view=<monitor>`: the picture's window, full screen in front of everything, as
//! the person at the screen. Frames come on stdin (their length in four bytes, then the frame);
//! what it has to say goes to stdout, a line each: `keyframe`, `error …`.
use super::display::{real_pixels, text, wide};
use super::player::BY_PERSON;
use super::{decode::Decoder, draw::Draw};
use std::io::{Read, Write};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{BOOL, COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::{SetThreadExecutionState, ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED};
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{RegisterHotKey, SetFocus, UnregisterHotKey, MOD_NOREPEAT, VK_ESCAPE};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// The first picture is ready: the window comes up.
const UP: u32 = WM_APP + 1;
const MAX: u32 = 32 << 20;
const HINT: &str = "Extra screen: press Esc to end it";

static MONITOR: OnceLock<String> = OnceLock::new();
/// The window changed: the last picture is drawn again.
static CHANGED: AtomicBool = AtomicBool::new(false);
static NOTE: AtomicIsize = AtomicIsize::new(0);

fn say(line: &str) {
    let mut o = std::io::stdout();
    let _ = writeln!(o, "{line}").and_then(|_| o.flush());
}

/// Where the picture goes: the monitor asked for, else the main one.
fn place() -> RECT {
    struct Find {
        name: String,
        at: Option<RECT>,
    }
    unsafe fn info(m: HMONITOR) -> MONITORINFOEXW {
        let mut i: MONITORINFOEXW = std::mem::zeroed();
        i.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
        GetMonitorInfoW(m, (&raw mut i).cast());
        i
    }
    unsafe extern "system" fn each(m: HMONITOR, _: HDC, _: *mut RECT, p: LPARAM) -> BOOL {
        let f = &mut *(p as *mut Find);
        let i = info(m);
        if text(&i.szDevice) == f.name {
            f.at = Some(i.monitorInfo.rcMonitor);
        }
        1
    }
    let mut f = Find { name: MONITOR.get().cloned().unwrap_or_default(), at: None };
    unsafe {
        EnumDisplayMonitors(null_mut(), null(), Some(each), &raw mut f as LPARAM);
        f.at.unwrap_or_else(|| info(MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY)).monitorInfo.rcMonitor)
    }
}

/// Windows lets only the program in front give the keyboard away: for a moment this is part of it.
unsafe fn to_front(w: HWND) {
    let front = GetForegroundWindow();
    let (me, other) = (GetCurrentThreadId(), GetWindowThreadProcessId(front, null_mut()));
    let joined = other != 0 && other != me && AttachThreadInput(other, me, 1) != 0;
    BringWindowToTop(w);
    SetForegroundWindow(w);
    SetFocus(w);
    if joined {
        AttachThreadInput(other, me, 0);
    }
}

/// With one monitor Esc is for the picture, whichever program has the keyboard. With several the
/// person may be working on another one: then it is Esc in this window, after a click in it.
unsafe fn keys(w: HWND) {
    UnregisterHotKey(w, 1);
    if GetSystemMetrics(SM_CMONITORS) == 1 {
        RegisterHotKey(w, 1, MOD_NOREPEAT, VK_ESCAPE as u32);
    }
}

unsafe fn note(over: HWND) {
    let scale = GetDpiForWindow(over).max(96) as i32;
    let (w, h) = (360 * scale / 96, 44 * scale / 96);
    let mut r: RECT = std::mem::zeroed();
    GetWindowRect(over, &mut r);
    let n = CreateWindowExW(WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, wide("ItAiExtraScreenNote").as_ptr(), wide(HINT).as_ptr(), WS_POPUP, (r.left + r.right - w) / 2, r.bottom - 2 * h, w, h, over, null_mut(), GetModuleHandleW(null()), null());
    if !n.is_null() {
        SetLayeredWindowAttributes(n, 0 as COLORREF, 210, LWA_ALPHA);
        ShowWindow(n, SW_SHOWNOACTIVATE);
        NOTE.store(n as isize, Ordering::Relaxed);
        SetTimer(over, 2, 4000, None);
    }
}

unsafe extern "system" fn note_proc(w: HWND, m: u32, a: WPARAM, b: LPARAM) -> LRESULT {
    if m != WM_PAINT {
        return DefWindowProcW(w, m, a, b);
    }
    let mut p: PAINTSTRUCT = std::mem::zeroed();
    let dc = BeginPaint(w, &mut p);
    let mut r: RECT = std::mem::zeroed();
    GetClientRect(w, &mut r);
    let f = CreateFontW(-(r.bottom * 2 / 5), 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, CLEARTYPE_QUALITY as u32, 0, wide("Segoe UI").as_ptr());
    let old = SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT as i32);
    SetTextColor(dc, 0xFFFFFF);
    let t = wide(HINT);
    DrawTextW(dc, t.as_ptr(), t.len() as i32 - 1, &mut r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, old);
    DeleteObject(f);
    EndPaint(w, &p);
    0
}

unsafe extern "system" fn proc(w: HWND, m: u32, a: WPARAM, b: LPARAM) -> LRESULT {
    match m {
        UP => {
            ShowWindow(w, SW_SHOW);
            to_front(w);
            keys(w);
            note(w);
            0
        }
        WM_KEYDOWN if a == VK_ESCAPE as usize => std::process::exit(BY_PERSON),
        WM_HOTKEY | WM_CLOSE => std::process::exit(BY_PERSON),
        WM_LBUTTONDOWN | WM_RBUTTONDOWN => {
            to_front(w);
            0
        }
        WM_SETCURSOR => {
            SetCursor(null_mut());
            1
        }
        WM_ERASEBKGND if IsWindowVisible(w) != 0 => 1,
        WM_PAINT => {
            ValidateRect(w, null());
            CHANGED.store(true, Ordering::Relaxed);
            0
        }
        WM_TIMER if a == 2 => {
            KillTimer(w, 2);
            DestroyWindow(NOTE.swap(0, Ordering::Relaxed) as HWND);
            0
        }
        WM_TIMER | WM_DISPLAYCHANGE => {
            // Another mode, or the monitors changed places.
            let (r, mut now) = (place(), std::mem::zeroed::<RECT>());
            GetWindowRect(w, &mut now);
            if (r.left, r.top, r.right, r.bottom) != (now.left, now.top, now.right, now.bottom) {
                SetWindowPos(w, HWND_TOPMOST, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOACTIVATE);
                CHANGED.store(true, Ordering::Relaxed);
            }
            if m == WM_DISPLAYCHANGE && IsWindowVisible(w) != 0 {
                keys(w);
            }
            0
        }
        // The size is the monitor's, whatever its scaling becomes.
        WM_DPICHANGED => 0,
        _ => DefWindowProcW(w, m, a, b),
    }
}

pub fn run(monitor: &str) -> i32 {
    real_pixels();
    let _ = MONITOR.set(monitor.to_string());
    unsafe {
        // Also turns a monitor on that went dark. Ends with this thread.
        SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED);
        let me = GetModuleHandleW(null());
        let black = GetStockObject(BLACK_BRUSH);
        for (name, f) in [("ItAiExtraScreen", proc as unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT), ("ItAiExtraScreenNote", note_proc)] {
            let name = wide(name);
            let c = WNDCLASSEXW { cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32, style: 0, lpfnWndProc: Some(f), cbClsExtra: 0, cbWndExtra: 0, hInstance: me, hIcon: null_mut(), hCursor: null_mut(), hbrBackground: black, lpszMenuName: null(), lpszClassName: name.as_ptr(), hIconSm: null_mut() };
            RegisterClassExW(&c);
        }
        let r = place();
        let w = CreateWindowExW(WS_EX_TOPMOST, wide("ItAiExtraScreen").as_ptr(), wide("Extra screen").as_ptr(), WS_POPUP, r.left, r.top, r.right - r.left, r.bottom - r.top, null_mut(), null_mut(), me, null());
        if w.is_null() {
            say(&format!("error the window: {}", std::io::Error::last_os_error()));
            return 1;
        }
        SetTimer(w, 1, 1000, None);
        let window = w as isize;
        std::thread::spawn(move || {
            let r = pictures(window);
            if let Err(e) = &r {
                say(&format!("error {e}"));
            }
            std::process::exit(r.is_err() as i32);
        });
        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&m);
        }
    }
    0
}

/// One frame from stdin; None at the end of it.
fn frame(i: &mut impl Read) -> Option<Vec<u8>> {
    let mut n = [0u8; 4];
    i.read_exact(&mut n).ok()?;
    let n = Some(u32::from_le_bytes(n)).filter(|n| *n <= MAX)?;
    let mut b = vec![0; n as usize];
    i.read_exact(&mut b).ok()?;
    Some(b)
}

fn has_keyframe(f: &[u8]) -> bool {
    f.windows(4).any(|w| w[..3] == [0, 0, 1] && w[3] & 31 == 5)
}

fn size(window: isize) -> (u32, u32) {
    let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    unsafe { GetClientRect(window as HWND, &mut r) };
    (r.right.max(0) as u32, r.bottom.max(0) as u32)
}

/// The window's pictures and the decoder. The graphics card decodes when it can.
struct Works {
    decoder: Decoder,
    draw: Draw,
}

fn works(window: isize, card: &mut bool) -> Result<Works, String> {
    let draw = Draw::new(window)?;
    if *card && draw.card {
        if let Ok(decoder) = draw.manager().and_then(|m| Decoder::new(Some(&m))) {
            return Ok(Works { decoder, draw });
        }
    }
    *card = false;
    Ok(Works { decoder: Decoder::new(None)?, draw })
}

/// Shows what comes on stdin until it ends. After a failure it starts afresh at a keyframe, without
/// the graphics card's decoder if that was in use; it gives up when that keeps happening.
fn pictures(window: isize) -> Result<(), String> {
    let (tx, rx) = sync_channel::<Vec<u8>>(0);
    std::thread::spawn(move || {
        let mut i = std::io::stdin().lock();
        while let Some(f) = frame(&mut i) {
            if tx.send(f).is_err() {
                return;
            }
        }
    });
    let mut card = true;
    let mut works_ = Some(works(window, &mut card)?);
    let (mut up, mut waiting) = (false, false);
    let mut failed: Vec<Instant> = vec![];
    let mut drawn = Instant::now();
    loop {
        let f = match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(f) => Some(f),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        if waiting && f.as_ref().is_some_and(|f| !has_keyframe(f)) {
            continue;
        }
        let r = (|| {
            if works_.is_none() {
                works_ = Some(works(window, &mut card)?);
            }
            let Works { decoder, draw } = works_.as_mut().unwrap();
            let Some(f) = f else {
                if up && (CHANGED.swap(false, Ordering::Relaxed) || drawn.elapsed() > Duration::from_secs(1)) {
                    drawn = Instant::now();
                    return draw.show(size(window));
                }
                return Ok(());
            };
            waiting = false;
            decoder.decode(&f, &mut |at, shape| {
                draw.take(at, shape)?;
                if !up {
                    up = true;
                    unsafe { SendMessageW(window as HWND, UP, 0, 0) };
                }
                CHANGED.store(false, Ordering::Relaxed);
                drawn = Instant::now();
                draw.show(size(window))
            })?;
            Ok(())
        })();
        if let Err(e) = r {
            failed.retain(|t| t.elapsed() < Duration::from_secs(20));
            failed.push(Instant::now());
            if failed.len() > 5 {
                return Err(e);
            }
            works_ = None;
            card = false;
            waiting = true;
            say("keyframe");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
