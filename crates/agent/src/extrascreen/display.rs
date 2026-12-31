// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The main monitor's modes, read and changed as the person signed in at the screen: GNOME's own
//! `org.gnome.Mutter.DisplayConfig` on Wayland, `xrandr` on X11. A change is temporary: the desktop
//! forgets it when it starts again.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::{Command, Stdio};
use zbus::zvariant::{OwnedValue, Value};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Mode {
    pub id: String,
    pub width: u32,
    pub height: u32,
    pub hertz: f64,
}

/// The monitor the picture goes on.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Screen {
    pub connector: String,
    pub current: String,
    pub scale: f64,
    pub modes: Vec<Mode>,
    /// How many monitors are on.
    pub monitors: usize,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "op", rename_all = "lowercase")]
pub(super) enum Ask {
    Read,
    Set { connector: String, mode: String, scale: Option<f64> },
}

/// `--extra-screen-helper`: one question on stdin, one answer on stdout, as the desktop's person.
pub(super) fn helper() -> i32 {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("extra screen: not started as root");
        return 2;
    }
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    let r = serde_json::from_str::<Ask>(&line).map_err(|_| "started by the agent, not by hand".to_string()).and_then(answer);
    match r {
        Ok(s) => println!("{}", serde_json::json!({"screen": s})),
        Err(e) => println!("{}", serde_json::json!({"error": e})),
    }
    0
}

fn answer(a: Ask) -> Result<Screen, String> {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    if set("WAYLAND_DISPLAY") {
        mutter(a)
    } else if set("DISPLAY") {
        x11(a)
    } else {
        Err("no desktop found".into())
    }
}

// ---- GNOME ----

type Spec = (String, String, String, String);
type MMode = (String, i32, i32, f64, f64, Vec<f64>, HashMap<String, OwnedValue>);
type Monitor = (Spec, Vec<MMode>, HashMap<String, OwnedValue>);
type Logical = (i32, i32, f64, u32, bool, Vec<Spec>, HashMap<String, OwnedValue>);
type State = (u32, Vec<Monitor>, Vec<Logical>, HashMap<String, OwnedValue>);
type NewLogical = (i32, i32, f64, u32, bool, Vec<(String, String, HashMap<String, Value<'static>>)>);

fn flag(m: &HashMap<String, OwnedValue>, k: &str) -> bool {
    m.get(k).and_then(|v| bool::try_from(v).ok()).unwrap_or(false)
}

fn main_of(s: &State) -> Result<(&Logical, &Monitor), String> {
    let l = s.2.iter().find(|l| l.4).or(s.2.first()).ok_or("no monitor is on")?;
    let c = &l.5.first().ok_or("no monitor is on")?.0;
    let m = s.1.iter().find(|m| &m.0 .0 == c).ok_or("no monitor is on")?;
    Ok((l, m))
}

fn screen_of(s: &State) -> Result<Screen, String> {
    let (l, m) = main_of(s)?;
    let modes: Vec<Mode> = m.1.iter().filter(|x| !flag(&x.6, "is-interlaced")).map(|x| Mode { id: x.0.clone(), width: x.1.max(0) as u32, height: x.2.max(0) as u32, hertz: hertz(x.3) }).collect();
    let current = m.1.iter().find(|x| flag(&x.6, "is-current")).map(|x| x.0.clone()).unwrap_or_default();
    Ok(Screen { connector: m.0 .0.clone(), current, scale: l.2, modes: sorted(modes), monitors: s.2.len() })
}

fn hertz(f: f64) -> f64 {
    (f * 1000.0).round() / 1000.0
}

fn sorted(mut v: Vec<Mode>) -> Vec<Mode> {
    v.sort_by(|a, b| (b.width * b.height, b.width).cmp(&(a.width * a.height, a.width)).then(b.hertz.total_cmp(&a.hertz)));
    v.dedup_by(|a, b| a.id == b.id);
    v
}

/// The whole layout again, with the main monitor in `mode`: what stands right of it or below it moves.
fn layout(s: &State, mode: &str, scale: Option<f64>) -> Result<Vec<NewLogical>, String> {
    let (main, mon) = main_of(s)?;
    let new = mon.1.iter().find(|m| m.0 == mode).ok_or("the monitor has no such mode")?;
    let old = mon.1.iter().find(|m| flag(&m.6, "is-current")).unwrap_or(new);
    let want = scale.unwrap_or(main.2);
    let scale = new.5.iter().copied().min_by(|a, b| (a - want).abs().total_cmp(&(b - want).abs())).unwrap_or(1.0);
    // Layout mode 1 counts in scaled pixels, 2 in the monitor's own.
    let logical = s.3.get("layout-mode").and_then(|v| u32::try_from(v).ok()).unwrap_or(1) == 1;
    let size = |m: &MMode, sc: f64| {
        let d = |n: i32| if logical { (n as f64 / sc).round() as i32 } else { n };
        // Turned by 90 or 270 degrees.
        if main.3 % 2 == 1 { (d(m.2), d(m.1)) } else { (d(m.1), d(m.2)) }
    };
    let ((ow, oh), (nw, nh)) = (size(old, main.2), size(new, scale));
    s.2.iter()
        .map(|l| {
            let is_main = l.0 == main.0 && l.1 == main.1;
            let x = if !is_main && l.0 >= main.0 + ow { l.0 + nw - ow } else { l.0 };
            let y = if !is_main && l.1 >= main.1 + oh { l.1 + nh - oh } else { l.1 };
            let mons = l
                .5
                .iter()
                .map(|sp| {
                    let own = || s.1.iter().find(|m| m.0 .0 == sp.0).and_then(|m| m.1.iter().find(|x| flag(&x.6, "is-current"))).map(|x| x.0.clone());
                    let id = if sp.0 == mon.0 .0 { Some(mode.to_string()) } else { own() };
                    id.map(|id| (sp.0.clone(), id, HashMap::new())).ok_or_else(|| format!("monitor {} has no mode", sp.0))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((x, y, if is_main { scale } else { l.2 }, l.3, l.4, mons))
        })
        .collect()
}

fn mutter(a: Ask) -> Result<Screen, String> {
    let c = zbus::blocking::Connection::session().map_err(|e| format!("the desktop's message bus: {e}"))?;
    let name = "org.gnome.Mutter.DisplayConfig";
    let p = zbus::blocking::Proxy::new(&c, name, "/org/gnome/Mutter/DisplayConfig", name).map_err(|e| e.to_string())?;
    let read = || -> Result<State, String> {
        p.call("GetCurrentState", &()).map_err(|e| match e {
            zbus::Error::MethodError(n, ..) if n.as_str().ends_with("ServiceUnknown") || n.as_str().ends_with("NameHasNoOwner") => "this desktop is not supported yet: GNOME on Wayland, or X11".into(),
            e => format!("GNOME's display settings: {e}"),
        })
    };
    let s = read()?;
    let Ask::Set { connector, mode, scale } = a else {
        return screen_of(&s);
    };
    let now = screen_of(&s)?;
    if now.connector != connector {
        return Err("the main monitor is another one now".into());
    }
    // A blanked monitor comes back on. This does not touch the lock screen.
    let _ = p.set_property("PowerSaveMode", 0i32);
    if now.current == mode && scale.is_none_or(|x| (x - now.scale).abs() < 0.01) {
        return Ok(now);
    }
    let l = layout(&s, &mode, scale)?;
    // Method 1: temporary, without GNOME's "keep these settings?" question.
    p.call::<_, _, ()>("ApplyMonitorsConfig", &(s.0, 1u32, l, HashMap::<String, Value>::new())).map_err(|e| format!("GNOME refused the mode: {e}"))?;
    screen_of(&read()?)
}

// ---- X11 ----

fn xrandr(args: &[&str]) -> Result<String, String> {
    let o = Command::new("xrandr").args(args).stdin(Stdio::null()).output().map_err(|e| format!("xrandr: {e}"))?;
    if !o.status.success() {
        return Err(format!("xrandr: {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// `xrandr --query`: the primary monitor, else the first that is on.
fn parse_xrandr(out: &str) -> Result<Screen, String> {
    let mut all: Vec<(bool, Screen)> = vec![];
    for l in out.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if !l.starts_with(' ') {
            if w.get(1) == Some(&"connected") {
                all.push((w.get(2) == Some(&"primary"), Screen { connector: w[0].into(), scale: 1.0, ..Default::default() }));
            } else if w.get(1) == Some(&"disconnected") {
                all.push((false, Screen::default()));
            }
            continue;
        }
        let (Some((_, s)), Some((x, y))) = (all.last_mut(), w.first().and_then(|r| r.split_once('x'))) else { continue };
        // An interlaced mode ends in "i", and is left out.
        let (Ok(width), Ok(height)) = (x.parse(), y.parse()) else { continue };
        for r in &w[1..] {
            let n = r.trim_end_matches(['*', '+']);
            let Ok(h) = n.parse::<f64>() else { continue };
            let id = format!("{x}x{y}@{n}");
            if r.contains('*') {
                s.current = id.clone();
            }
            s.modes.push(Mode { id, width, height, hertz: h });
        }
    }
    let on: Vec<_> = all.into_iter().filter(|(_, s)| !s.current.is_empty()).collect();
    let n = on.len();
    let i = on.iter().position(|(p, _)| *p).unwrap_or(0);
    let (_, mut s) = on.into_iter().nth(i).ok_or("no monitor is on")?;
    s.monitors = n;
    s.modes = sorted(s.modes);
    Ok(s)
}

fn x11(a: Ask) -> Result<Screen, String> {
    let read = || parse_xrandr(&xrandr(&["--query"])?);
    let s = read()?;
    let Ask::Set { connector, mode, .. } = a else {
        return Ok(s);
    };
    if s.connector != connector {
        return Err("the main monitor is another one now".into());
    }
    let _ = Command::new("xset").args(["dpms", "force", "on"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    if s.current == mode {
        return Ok(s);
    }
    if !s.modes.iter().any(|m| m.id == mode) {
        return Err("the monitor has no such mode".into());
    }
    let (size, rate) = mode.split_once('@').ok_or("the monitor has no such mode")?;
    xrandr(&["--output", &connector, "--mode", size, "--rate", rate])?;
    read()
}

#[cfg(test)]
mod tests {
    use super::*;

    const XRANDR: &str = "Screen 0: minimum 320 x 200, current 4480 x 1440, maximum 16384 x 16384
HDMI-1 connected 1920x1080+0+0 (normal left inverted right x axis y axis) 527mm x 296mm
   1920x1080     60.00*+  50.00
DP-1 disconnected (normal left inverted right x axis y axis)
DP-2 connected primary 2560x1440+1920+0 (normal left inverted right x axis y axis) 597mm x 336mm
   2560x1440     59.95 +  74.97* 
   1920x1080i    60.00
   1920x1080     60.00    74.97
";

    #[test]
    fn xrandr_gives_the_primary_monitors_modes() {
        let s = parse_xrandr(XRANDR).unwrap();
        assert_eq!((s.connector.as_str(), s.current.as_str(), s.monitors), ("DP-2", "2560x1440@74.97", 2));
        assert_eq!(s.modes.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), ["2560x1440@74.97", "2560x1440@59.95", "1920x1080@74.97", "1920x1080@60.00"]);
        assert!(parse_xrandr("DP-1 disconnected (normal)\n").is_err());
    }

    fn m(id: &str, w: i32, h: i32, hz: f64, on: bool) -> MMode {
        let p = if on { HashMap::from([("is-current".to_string(), OwnedValue::from(true))]) } else { HashMap::new() };
        (id.into(), w, h, hz, 1.0, vec![1.0, 1.25, 2.0], p)
    }

    fn sp(c: &str) -> Spec {
        (c.into(), "V".into(), "P".into(), "S".into())
    }

    fn state() -> State {
        (
            7,
            vec![
                (sp("DP-1"), vec![m("4k60", 3840, 2160, 59.996999740600586, true), m("hd75", 1920, 1080, 75.0, false)], HashMap::new()),
                (sp("DP-2"), vec![m("side", 1920, 1080, 60.0, true)], HashMap::new()),
            ],
            vec![(0, 0, 2.0, 0, true, vec![sp("DP-1")], HashMap::new()), (1920, 0, 1.0, 0, false, vec![sp("DP-2")], HashMap::new())],
            HashMap::from([("layout-mode".to_string(), OwnedValue::from(1u32))]),
        )
    }

    #[test]
    fn a_new_mode_keeps_the_other_monitor_beside_it() {
        let s = state();
        let r = screen_of(&s).unwrap();
        assert_eq!((r.connector.as_str(), r.current.as_str(), r.scale, r.monitors, r.modes[0].hertz), ("DP-1", "4k60", 2.0, 2, 59.997));
        let l = layout(&s, "hd75", Some(1.0)).unwrap();
        assert_eq!((l[0].0, l[0].2, l[0].5[0].1.as_str()), (0, 1.0, "hd75"));
        assert_eq!((l[1].0, l[1].2, l[1].5[0].1.as_str()), (1920, 1.0, "side"));
        // At twice the scale it is half as wide, and the other one moves up to it.
        assert_eq!(layout(&s, "hd75", None).unwrap()[1].0, 960);
        assert!(layout(&s, "nope", None).is_err());
    }
}
