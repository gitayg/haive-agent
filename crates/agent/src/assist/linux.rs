// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Linux: a StatusNotifierItem (KDE, Xfce, Cinnamon, MATE, Ubuntu's GNOME), and an entry in the
//! app menu for desktops that show no such icons (GNOME elsewhere). The pages open in a
//! browser, as an app window of their own where a Chromium one is installed.
use super::{Pages, Person};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The helper as `who`, with what a program of their session needs and nothing of the agent's.
pub(super) fn command(exe: &Path, who: &Person) -> Command {
    let mut c = Command::new(exe);
    c.arg(super::HELPER);
    if who.change {
        let run = format!("/run/user/{}", who.uid);
        c.env_clear().envs([
            ("HOME", who.home.as_str()),
            ("USER", &who.name),
            ("LOGNAME", &who.name),
            ("PATH", "/usr/local/bin:/usr/bin:/bin:/snap/bin"),
            ("LANG", "C.UTF-8"),
            ("XDG_RUNTIME_DIR", &run),
            ("DBUS_SESSION_BUS_ADDRESS", &format!("unix:path={run}/bus")),
        ]);
        // As root, std empties the list of extra groups with it.
        c.gid(who.gid).uid(who.uid);
        c.current_dir("/");
    }
    c
}

fn runtime_file() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()).map(|d| PathBuf::from(d).join("it-ai-assistant.json"))
}

fn data_home() -> Option<PathBuf> {
    match std::env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        Some(d) => Some(d.into()),
        None => std::env::var_os("HOME").filter(|d| !d.is_empty()).map(|h| PathBuf::from(h).join(".local/share")),
    }
}

/// `s` as one quoted argument of a desktop entry's Exec.
fn exec_quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            // Escaped for the quotes, and the backslash again for the entry's own strings.
            '"' | '`' | '$' => o.extend(['\\', '\\', c]),
            '\\' => o.push_str("\\\\\\\\"),
            '%' => o.push_str("%%"),
            _ => o.push(c),
        }
    }
    o + "\""
}

pub(super) fn menu_entry(exe: &str, icon: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=IT Assistant\nComment=Get help with this computer\nExec={} {}\nIcon={icon}\nTerminal=false\nCategories=Utility;\nKeywords=help;support;IT;admin;\n",
        exec_quote(exe),
        super::OPEN
    )
}

/// The files that let the app menu's entry reach this helper; gone again when it ends.
struct Files(Vec<PathBuf>);

impl Files {
    fn put(pages: &Pages) -> Files {
        let mut made = vec![];
        if let (Some(f), Ok(j)) = (runtime_file(), serde_json::to_string(pages)) {
            // Its own new file, readable by this account alone: it holds the page key.
            let _ = std::fs::remove_file(&f);
            if std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&f).and_then(|mut o| o.write_all(j.as_bytes())).is_ok() {
                made.push(f);
            }
        }
        if let (Some(d), Ok(exe)) = (data_home(), std::env::current_exe()) {
            let icon = d.join("icons/hicolor/scalable/apps/it-ai-assistant.svg");
            let entry = d.join("applications/it-ai-assistant.desktop");
            let write = |p: &Path, s: &str| p.parent().map(std::fs::create_dir_all).transpose().and_then(|_| std::fs::write(p, s)).is_ok();
            if write(&icon, SVG) && write(&entry, &menu_entry(&exe.to_string_lossy(), &icon.to_string_lossy())) {
                made.push(entry);
                made.push(icon);
            }
        }
        Files(made)
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        for f in &self.0 {
            let _ = std::fs::remove_file(f);
        }
    }
}

const SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><path fill="#5b9dff" d="M24 10h52a18 18 0 0 1 18 18v28a18 18 0 0 1-18 18H48L24 93V74a18 18 0 0 1-18-18V28a18 18 0 0 1 18-18z"/><g fill="#fff"><circle cx="30" cy="42" r="6.5"/><circle cx="50" cy="42" r="6.5"/><circle cx="70" cy="42" r="6.5"/></g></svg>"##;

struct Icon(Pages);

impl ksni::Tray for Icon {
    // Left click opens the menu too, as on Windows.
    const MENU_ON_ACTIVATE: bool = true;
    fn id(&self) -> String {
        "it-ai-assistant".into()
    }
    fn title(&self) -> String {
        "IT Assistant".into()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        [22, 48].into_iter().map(|n| ksni::Icon { width: n as i32, height: n as i32, data: argb(super::icon::rgba(n, false)) }).collect()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "IT-AI \u{2014} click for actions".into(), ..Default::default() }
    }
    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;
        vec![
            StandardItem { label: super::ASK.into(), activate: Box::new(|t: &mut Self| open(&t.0.chat, CHAT)), ..Default::default() }.into(),
            StandardItem { label: super::ADMIN.into(), activate: Box::new(|t: &mut Self| open(&t.0.admin, ADMIN)), ..Default::default() }.into(),
        ]
    }
}

/// The network byte order the specification asks for.
fn argb(mut v: Vec<u8>) -> Vec<u8> {
    v.chunks_exact_mut(4).for_each(|p| p.rotate_right(1));
    v
}

const CHAT: (u32, u32) = (420, 640);
const ADMIN: (u32, u32) = (400, 480);

pub(super) fn helper(pages: Pages) -> i32 {
    let files = Files::put(&pages);
    // No panel yet, or a desktop without such icons: it waits for one.
    use ksni::blocking::TrayMethods;
    let tray = Icon(pages.clone()).assume_sni_available(true).spawn();
    if let Err(e) = &tray {
        eprintln!("assistant: no tray icon, only the app menu's entry: {e}");
    }
    super::follow(|what| match what {
        "chat" => open(&pages.chat, CHAT),
        "admin" => open(&pages.admin, ADMIN),
        _ => {}
    });
    drop(files);
    0
}

/// The app menu's entry: the chat of the helper that is running.
pub(super) fn open_running() -> i32 {
    let p = runtime_file().and_then(|f| std::fs::read_to_string(f).ok()).and_then(|s| serde_json::from_str::<Pages>(&s).ok());
    match p {
        Some(p) if super::local(&p.chat) => {
            open(&p.chat, CHAT);
            0
        }
        _ => {
            let _ = Command::new("notify-send").args(["IT Assistant", "The IT-AI agent is not running on this computer."]).status();
            eprintln!("The IT-AI agent is not running on this computer.");
            1
        }
    }
}

const CHROMIUM: [&str; 6] = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"];

fn in_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(name)).find(|p| p.is_file())
}

/// The command that shows `url`.
fn viewer(url: &str, (w, h): (u32, u32), find: impl Fn(&str) -> Option<PathBuf>) -> Option<Vec<String>> {
    if let Some(exe) = CHROMIUM.iter().find_map(|n| find(n)) {
        return Some(vec![exe.to_string_lossy().into(), format!("--app={url}"), format!("--window-size={w},{h}")]);
    }
    find("xdg-open").map(|x| vec![x.to_string_lossy().into(), url.into()])
}

fn open(url: &str, size: (u32, u32)) {
    let Some(v) = viewer(url, size, in_path) else {
        eprintln!("assistant: no browser found to open the chat in");
        return;
    };
    // Through the person's own service manager: it knows their display, and a browser started
    // by the agent's service would be stopped with it at every update.
    let quiet = |c: &mut Command| c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).spawn();
    let by_manager = in_path("systemd-run").is_some_and(|s| {
        quiet(Command::new(s).args(["--user", "--quiet", "--collect", "--"]).args(&v)).and_then(|mut c| c.wait()).is_ok_and(|s| s.success())
    });
    if by_manager {
        return;
    }
    match quiet(Command::new(&v[0]).args(&v[1..])) {
        Ok(mut c) => {
            std::thread::spawn(move || c.wait());
        }
        Err(e) => eprintln!("assistant: {}: {e}", v[0]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_window_where_there_is_a_chromium_browser() {
        let has = |names: &'static [&'static str]| move |n: &str| names.contains(&n).then(|| PathBuf::from("/usr/bin").join(n));
        let u = "http://127.0.0.1:1/chat#k=a";
        assert_eq!(viewer(u, CHAT, has(&["xdg-open", "chromium"])).unwrap(), ["/usr/bin/chromium", "--app=http://127.0.0.1:1/chat#k=a", "--window-size=420,640"]);
        assert_eq!(viewer(u, CHAT, has(&["xdg-open"])).unwrap(), ["/usr/bin/xdg-open", u]);
        assert_eq!(viewer(u, CHAT, has(&[])), None);
    }

    #[test]
    fn the_menu_entry_has_no_key_and_quotes_its_program() {
        let e = menu_entry("/home/a b/50%/it-ai", "/i.svg");
        assert!(e.contains("Exec=\"/home/a b/50%%/it-ai\" --assistant\n"), "{e}");
        assert!(!e.contains("k="));
        assert_eq!(exec_quote("a$b"), "\"a\\\\$b\"");
    }

    #[test]
    fn pixels_in_network_order() {
        assert_eq!(argb(vec![1, 2, 3, 4, 5, 6, 7, 8]), [4, 1, 2, 3, 8, 5, 6, 7]);
    }

    #[test]
    fn a_root_agent_changes_to_the_person_and_passes_nothing_of_its_own() {
        let who = Person { name: "dana".into(), uid: 1000, gid: 1000, home: "/home/dana".into(), change: true };
        let c = command(Path::new("/usr/local/bin/it-ai"), &who);
        let env: Vec<_> = c.get_envs().map(|(k, v)| (k.to_string_lossy().into_owned(), v.unwrap().to_string_lossy().into_owned())).collect();
        assert!(env.contains(&("DBUS_SESSION_BUS_ADDRESS".into(), "unix:path=/run/user/1000/bus".into())));
        assert_eq!(env.len(), 7);
    }
}
