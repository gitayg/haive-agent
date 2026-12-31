// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The main monitor's modes, read and changed in the session of the person at the screen. A change
//! is never saved: it is this helper's, and ends with it.
use crate::extrascreen::common::{sorted, Ask, Mode, Screen};
use std::io::Write;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::POINT;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, MDT_EFFECTIVE_DPI};

const ATTACHED: u32 = 1;
const PRIMARY: u32 = 4;
const MIRROR: u32 = 8;
const INTERLACED: u32 = 2;

pub(super) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub(super) fn text(b: &[u16]) -> String {
    String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())])
}

/// Sizes in the monitor's own pixels, whatever its scaling.
pub(super) fn real_pixels() {
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

/// `--extra-screen-helper`: a question a line on stdin, an answer a line on stdout.
pub fn helper() -> i32 {
    real_pixels();
    let mut held = None;
    let mut line = String::new();
    while matches!(std::io::stdin().read_line(&mut line), Ok(1..)) {
        let r = serde_json::from_str::<Ask>(&line).map_err(|_| "started by the agent, not by hand".to_string()).and_then(|a| answer(a, &mut held));
        line.clear();
        let mut v = match r {
            Ok(s) => serde_json::json!({"screen": s}),
            Err(e) => serde_json::json!({"error": e}),
        };
        v["held"] = held.is_some().into();
        let mut o = std::io::stdout();
        if writeln!(o, "{v}").and_then(|_| o.flush()).is_err() {
            break;
        }
    }
    if let Some(d) = held {
        back(&d);
    }
    0
}

/// The main monitor's name, and how many are on.
fn main_monitor() -> Result<(String, usize), String> {
    let (mut main, mut n) = (None, 0);
    for i in 0.. {
        let mut d: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
        d.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
        if unsafe { EnumDisplayDevicesW(null(), i, &mut d, 0) } == 0 {
            break;
        }
        if d.StateFlags & ATTACHED != 0 && d.StateFlags & MIRROR == 0 {
            n += 1;
            if main.is_none() || d.StateFlags & PRIMARY != 0 {
                main = Some(text(&d.DeviceName));
            }
        }
    }
    Ok((main.ok_or("no monitor is on")?, n))
}

fn setting(device: &str, which: u32) -> Option<DEVMODEW> {
    let mut m: DEVMODEW = unsafe { std::mem::zeroed() };
    m.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
    (unsafe { EnumDisplaySettingsExW(wide(device).as_ptr(), which, &mut m, 0) } != 0).then_some(m)
}

fn id(m: &DEVMODEW) -> String {
    format!("{}x{}@{}", m.dmPelsWidth, m.dmPelsHeight, m.dmDisplayFrequency)
}

/// Windows writes 59.94 as 59.
fn hertz(f: u32) -> f64 {
    match f {
        23 | 29 | 59 | 119 => ((f + 1) as f64 * 1e6 / 1001.0).round() / 1000.0,
        _ => f as f64,
    }
}

fn mode(m: &DEVMODEW) -> Mode {
    Mode { id: id(m), width: m.dmPelsWidth, height: m.dmPelsHeight, hertz: hertz(m.dmDisplayFrequency) }
}

fn all(device: &str) -> Vec<DEVMODEW> {
    (0..).map_while(|i| setting(device, i)).filter(|m| m.dmBitsPerPel == 32 && unsafe { m.Anonymous2.dmDisplayFlags } & INTERLACED == 0).collect()
}

fn read(device: String, monitors: usize) -> Result<Screen, String> {
    let now = setting(&device, ENUM_CURRENT_SETTINGS).ok_or("Windows does not say which mode the monitor is in")?;
    let mut modes: Vec<Mode> = all(&device).iter().map(mode).collect();
    // Always there, also when a driver leaves it out of its list.
    modes.push(mode(&now));
    let mut dpi = (96, 96);
    unsafe { GetDpiForMonitor(MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY), MDT_EFFECTIVE_DPI, &mut dpi.0, &mut dpi.1) };
    Ok(Screen { connector: device, current: id(&now), scale: (dpi.0 as f64 / 96.0 * 100.0).round() / 100.0, modes: sorted(modes), monitors })
}

/// The mode that is saved in Windows.
fn back(device: &str) -> i32 {
    unsafe { ChangeDisplaySettingsExW(wide(device).as_ptr(), null(), null_mut(), 0, null()) }
}

fn answer(a: Ask, held: &mut Option<String>) -> Result<Screen, String> {
    let (main, n) = main_monitor()?;
    let Ask::Set { connector, mode: want, .. } = a else { return read(main, n) };
    let now = setting(&connector, ENUM_CURRENT_SETTINGS).ok_or("this monitor is not on any more")?;
    if id(&now) != want {
        if setting(&connector, ENUM_REGISTRY_SETTINGS).is_some_and(|s| id(&s) == want) {
            back(&connector);
            *held = None;
        }
        if setting(&connector, ENUM_CURRENT_SETTINGS).is_none_or(|m| id(&m) != want) {
            let m = all(&connector).into_iter().find(|m| id(m) == want).ok_or("the monitor has no such mode: take an id from modes")?;
            let set = |how| unsafe { ChangeDisplaySettingsExW(wide(&connector).as_ptr(), &m, null_mut(), how, null()) };
            let r = match set(CDS_TEST) {
                DISP_CHANGE_SUCCESSFUL => set(CDS_FULLSCREEN),
                r => r,
            };
            if r != DISP_CHANGE_SUCCESSFUL {
                return Err(format!("Windows did not change the monitor to {want} ({r})"));
            }
            *held = Some(connector.clone());
        }
    }
    read(connector, n)
}
