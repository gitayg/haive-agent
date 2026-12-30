// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! macOS: a menu bar icon and a window of its own (WKWebView), the crates tray.rs uses on Windows.
use super::{Pages, Person};
use std::path::Path;
use std::process::Command;
use tao::dpi::LogicalSize;
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopWindowTarget};
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
use tao::window::{Window, WindowBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIconBuilder};
use wry::{WebView, WebViewBuilder};

/// The helper as `who`. From a LaunchDaemon it also has to enter their session (`asuser`), or
/// there is no menu bar to put an icon in.
pub(super) fn command(exe: &Path, who: &Person) -> Command {
    if !who.change {
        let mut c = Command::new(exe);
        c.arg(super::HELPER);
        return c;
    }
    let mut c = Command::new("/bin/launchctl");
    c.args(["asuser", &who.uid.to_string(), "/usr/bin/sudo", "-n", "-H", "-u", &format!("#{}", who.uid), "--"]).arg(exe).arg(super::HELPER);
    c.env_clear().env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").current_dir("/");
    c
}

/// Only Linux has an app menu entry.
pub(super) fn open_running() -> i32 {
    eprintln!("Open the assistant from the IT-AI icon in the menu bar.");
    1
}

enum Do {
    Open(String),
    End,
}

type Win = Option<(Window, WebView)>;

pub(super) fn helper(pages: Pages) -> i32 {
    let mut el = EventLoopBuilder::<Do>::with_user_event().build();
    // No Dock icon, also when run outside IT-AI.app.
    el.set_activation_policy(ActivationPolicy::Accessory);
    let p = el.create_proxy();
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        let _ = p.send_event(Do::Open(e.id.0));
    }));
    let p = el.create_proxy();
    std::thread::spawn(move || {
        super::follow(|what| {
            let _ = p.send_event(Do::Open(what.into()));
        });
        let _ = p.send_event(Do::End);
    });

    let (mut tray, mut bar) = (None, None);
    let (mut chat, mut admin): (Win, Win) = (None, None);
    el.run(move |event, target, flow| {
        *flow = ControlFlow::Wait;
        match event {
            // AppKit is ready only now.
            Event::NewEvents(StartCause::Init) => {
                bar = Some(edit_menu());
                match icon() {
                    Ok(t) => tray = Some(t),
                    Err(e) => {
                        eprintln!("assistant: no menu bar icon: {e}");
                        std::process::exit(3);
                    }
                }
            }
            Event::UserEvent(Do::Open(what)) => match what.as_str() {
                "chat" => show(&mut chat, target, &pages.chat, "IT-AI \u{2014} IT Assistant", 420.0, 640.0),
                "admin" => show(&mut admin, target, &pages.admin, "IT-AI \u{2014} Request Admin", 400.0, 480.0),
                _ => {}
            },
            Event::UserEvent(Do::End) => {
                tray.take();
                bar.take();
                std::process::exit(0);
            }
            // Hidden, not closed: the conversation is still there when it is opened again.
            Event::WindowEvent { window_id, event: WindowEvent::CloseRequested, .. } => {
                for (w, _) in [&chat, &admin].into_iter().flatten() {
                    if w.id() == window_id {
                        w.set_visible(false);
                    }
                }
            }
            _ => {}
        }
    })
}

fn icon() -> Result<tray_icon::TrayIcon, String> {
    let menu = Menu::new();
    let items = [MenuItem::with_id("chat", super::ASK, true, None), MenuItem::with_id("admin", super::ADMIN, true, None)];
    for i in &items {
        menu.append(i).map_err(|e| e.to_string())?;
    }
    TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(true)
        .with_tooltip("IT-AI \u{2014} click for actions")
        .with_icon(Icon::from_rgba(super::icon::rgba(36, true), 36, 36).map_err(|e| e.to_string())?)
        .with_icon_as_template(true)
        .build()
        .map_err(|e| e.to_string())
}

/// Copy, paste and Command-W reach a window only through the app's menu.
fn edit_menu() -> Menu {
    let m = Menu::new();
    let (app, edit) = (Submenu::new("IT-AI", true), Submenu::new("Edit", true));
    let _ = app.append(&PredefinedMenuItem::close_window(None));
    let _ = edit.append_items(&[
        &PredefinedMenuItem::undo(None),
        &PredefinedMenuItem::redo(None),
        &PredefinedMenuItem::cut(None),
        &PredefinedMenuItem::copy(None),
        &PredefinedMenuItem::paste(None),
        &PredefinedMenuItem::select_all(None),
    ]);
    let _ = m.append_items(&[&app, &edit]);
    m.init_for_nsapp();
    m
}

fn show(slot: &mut Win, target: &EventLoopWindowTarget<Do>, url: &str, title: &str, w: f64, h: f64) {
    if let Some((win, _)) = slot {
        win.set_visible(true);
        win.set_focus();
        return;
    }
    let win = match WindowBuilder::new().with_title(title).with_inner_size(LogicalSize::new(w, h)).build(target) {
        Ok(w) => w,
        Err(e) => return eprintln!("assistant: no window: {e}"),
    };
    win.set_focus();
    match WebViewBuilder::new(&win).with_url(url).build() {
        Ok(v) => *slot = Some((win, v)),
        Err(e) => eprintln!("assistant: no web view: {e}"),
    }
}
