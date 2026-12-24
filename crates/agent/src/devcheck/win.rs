// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The Windows half: Run keys, Startup folders, scheduled tasks, administrators' SSH keys.
use std::path::Path;

use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
use winreg::types::FromRegValue;
use winreg::RegKey;

use super::{base, list, parse, runs, ssh_keys, Out};

pub fn startup_folder(o: &mut Out, user: &str, dir: &Path) {
    for f in list(o, user, dir) {
        if !base(&f).eq_ignore_ascii_case("desktop.ini") {
            runs(o, "startup", user, "Startup folder", &base(&f), "", "", &f, false);
        }
    }
}

fn run_keys(o: &mut Out, root: &RegKey, hive: &str, user: &str) {
    for k in ["Run", "RunOnce"] {
        for (view, soft) in [(KEY_WOW64_64KEY, "SOFTWARE"), (KEY_WOW64_32KEY, "SOFTWARE\\WOW6432Node")] {
            let path = format!(r"Software\Microsoft\Windows\CurrentVersion\{k}");
            let Ok(key) = root.open_subkey_with_flags(&path, KEY_READ | view) else { continue };
            for (name, v) in key.enum_values().flatten() {
                // A person's hive is shared by both views: say it once.
                let soft = if user.is_empty() { soft } else { "SOFTWARE" };
                let at = format!(r"{hive}\{soft}\Microsoft\Windows\CurrentVersion\{k}");
                runs(o, "startup", user, "Run key", &name, "", &String::from_reg_value(&v).unwrap_or_default(), Path::new(&at), false);
            }
        }
    }
}

pub fn collect(o: &mut Out) {
    run_keys(o, &RegKey::predef(HKEY_LOCAL_MACHINE), "HKLM", "");
    // Everyone signed in has their hive loaded here, under their SID.
    let users = RegKey::predef(HKEY_USERS);
    for sid in users.enum_keys().flatten().filter(|s| s.starts_with("S-1-") && !s.ends_with("_Classes") && s.len() > 12) {
        let Ok(k) = users.open_subkey_with_flags(&sid, KEY_READ) else { continue };
        let user = k.open_subkey("Volatile Environment").and_then(|e| e.get_value::<String, _>("USERNAME")).unwrap_or_else(|_| sid.clone());
        run_keys(o, &k, "HKCU", &user);
    }
    let data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    startup_folder(o, "", &Path::new(&data).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    ssh_keys(o, "Administrators", &Path::new(&data).join(r"ssh\administrators_authorized_keys"));

    let exe = Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\schtasks.exe");
    use std::os::windows::process::CommandExt;
    let r = std::process::Command::new(&exe).args(["/query", "/xml"]).stdin(std::process::Stdio::null()).creation_flags(0x0800_0000).output();
    match r {
        Ok(r) if r.status.success() => {
            for t in parse::schtasks(&String::from_utf8_lossy(&r.stdout)) {
                let kind = if t.when == "at sign-in" || t.when == "at start" { "startup" } else { "job" };
                runs(o, kind, &t.user, "Task Scheduler", &t.name, &t.when, &t.cmd, Path::new(&format!("\\{}", t.name)), false);
            }
        }
        _ => o.note("", &exe, "scheduled tasks could not be listed"),
    }
}
