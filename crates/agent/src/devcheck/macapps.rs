// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! A Mac's installed software: Homebrew's packages *and* the applications. It used to be
//! `brew list --versions || ls /Applications`, so a Mac with Homebrew never listed Chrome,
//! and an agent running as root (which brew refuses) listed no versions at all.
//! Read from the folders; brew itself is not run. Same `#pkgs` rows as LINUX_PACKAGES.
use std::path::{Path, PathBuf};

use super::{base, clean, read_json};

fn dirs(d: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir() && !base(p).starts_with('.')).collect();
    v.sort();
    v
}

fn app_version(app: &Path) -> String {
    let get = || -> Option<String> {
        let v: plist::Value = plist::Value::from_reader(std::io::Cursor::new(super::read(&app.join("Contents/Info.plist")).ok()?)).ok()?;
        let d = v.as_dictionary()?;
        d.get("CFBundleShortVersionString").or_else(|| d.get("CFBundleVersion"))?.as_string().map(String::from)
    };
    get().unwrap_or_default()
}

pub fn list_from(brew: &[PathBuf], apps: &[PathBuf]) -> String {
    let mut rows: Vec<String> = Vec::new();
    let mut add = |n: &str, v: &str, kind: &str, src: &str| rows.push(format!("{}\t{}\t\t{kind}\t{src}", clean(n), clean(v)));
    for b in brew {
        for p in dirs(&b.join("Cellar")) {
            for v in dirs(&p) {
                let asked = read_json(&v.join("INSTALL_RECEIPT.json")).and_then(|j| j.get("installed_on_request")?.as_bool());
                add(&base(&p), &base(&v), match asked { Some(true) => "manual", Some(false) => "auto", None => "" }, "brew");
            }
        }
        for p in dirs(&b.join("Caskroom")) {
            for v in dirs(&p) {
                add(&base(&p), &base(&v), "manual", "brew cask");
            }
        }
    }
    for root in apps {
        for p in dirs(root) {
            // One level of folders: Utilities, and suites such as Adobe's.
            let found = if p.extension().is_some_and(|e| e == "app") { vec![p] } else { dirs(&p) };
            for a in found.iter().filter(|a| a.extension().is_some_and(|e| e == "app")) {
                add(base(a).trim_end_matches(".app"), &app_version(a), "", "app");
            }
        }
    }
    rows.sort();
    rows.dedup();
    format!("#pkgs\tname\tversion\tarch\tkind\tsource\n{}", rows.join("\n"))
}

#[cfg(target_os = "macos")]
pub fn packages() -> String {
    let mut apps = vec![PathBuf::from("/Applications")];
    apps.extend(super::homes().into_iter().map(|h| h.dir.join("Applications")));
    list_from(&["/opt/homebrew".into(), "/usr/local".into()], &apps)
}
