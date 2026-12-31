// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What the picture needs of this Windows: its own H.264 decoder, and the port in its firewall.
//! Fixed commands: nothing in them comes from a request.
use super::state::PORT;
use crate::winservice::is_admin;
use std::fs::File;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::{LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL};
use winreg::{enums::*, RegKey};

const RULE: &str = "IT-AI extra screen";
const POLICY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

fn ports() -> String {
    format!("{PORT}-{}", PORT + 9)
}

fn exe() -> String {
    std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default()
}

/// This program only, the picture's ports only, from the local network only.
fn add_args(exe: &str) -> Vec<String> {
    let mut a: Vec<String> = ["advfirewall", "firewall", "add", "rule"].map(String::from).into();
    a.extend([format!("name=\"{RULE}\""), "dir=in".into(), "action=allow".into(), format!("program=\"{exe}\""), "protocol=TCP".into(), format!("localport={}", ports()), "remoteip=localsubnet".into(), "profile=any".into()]);
    a
}

fn delete_args() -> Vec<String> {
    let mut a: Vec<String> = ["advfirewall", "firewall", "delete", "rule"].map(String::from).into();
    a.push(format!("name=\"{RULE}\""));
    a
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Wall {
    Open,
    Closed,
    /// A rule keeps this program out, whatever others let in.
    Blocked,
}

/// What the firewall's own rules say (`v2.31|Action=Allow|Active=TRUE|Dir=In|App=…|Name=…|`).
fn judge(rules: impl Iterator<Item = String>, exe: &str) -> Wall {
    let mut w = Wall::Closed;
    for r in rules {
        let f = |k: &str| r.split('|').find_map(|x| x.split_once('=').filter(|(a, _)| *a == k).map(|(_, b)| b)).unwrap_or("");
        if f("Active") != "TRUE" || f("Dir") != "In" || f("App").to_lowercase() != exe.to_lowercase() || !matches!(f("Protocol"), "" | "6") {
            continue;
        }
        match f("Action") {
            "Block" => return Wall::Blocked,
            "Allow" if f("Name") == RULE => w = Wall::Open,
            _ => {}
        }
    }
    w
}

fn wall() -> Wall {
    let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(POLICY, KEY_READ) else { return Wall::Closed };
    let on = |p: &str| k.open_subkey(p).and_then(|k| k.get_value::<u32, _>("EnableFirewall")).unwrap_or(1) != 0;
    if !["DomainProfile", "StandardProfile", "PublicProfile"].into_iter().any(on) {
        return Wall::Open;
    }
    match k.open_subkey("FirewallRules") {
        Ok(r) => judge(r.enum_values().flatten().map(|(_, v)| v.to_string()), &exe()),
        Err(_) => Wall::Closed,
    }
}

/// Lets the ports through the firewall, or closes them again. Only an administrator's agent can;
/// `missing` says so for another one.
pub fn firewall(_: u16, open: bool) -> Result<(), String> {
    if !open {
        // The copy a service showed the picture with.
        let _ = std::fs::remove_dir_all(super::desk::copies());
    }
    if !is_admin() || (open && wall() == Wall::Open) {
        return Ok(());
    }
    // Also the one for the file an older agent ran from.
    let _ = crate::firewall::netsh(&delete_args());
    if !open {
        return Ok(());
    }
    match crate::firewall::netsh(&add_args(&exe())) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!("the Windows firewall: {}", String::from_utf8_lossy(&o.stdout).trim())),
        Err(e) => Err(format!("the Windows firewall: {e}")),
    }
}

/// The rule goes before the port: Windows else asks the person at the screen about it.
pub fn before_the_port() {
    if let Err(e) = firewall(PORT, true) {
        eprintln!("extra screen: {e}");
    }
}

pub fn ensure_player() -> Result<(), String> {
    Ok(())
}

/// Windows N, and Windows Server until it is added, come without the decoder.
fn decoder() -> Result<(), String> {
    static THERE: AtomicBool = AtomicBool::new(false);
    if !THERE.load(Ordering::Relaxed) {
        super::decode::Decoder::new(None)?;
        THERE.store(true, Ordering::Relaxed);
    }
    Ok(())
}

pub fn missing(on: bool, _: bool, trouble: &str) -> Vec<String> {
    let mut v = vec![];
    if let Err(e) = decoder() {
        let server = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion").and_then(|k| k.get_value::<String, _>("InstallationType")).is_ok_and(|t| t.starts_with("Server"));
        let how = if server { "powershell Install-WindowsFeature Server-Media-Foundation" } else { "DISM /Online /Add-Capability /CapabilityName:Media.MediaFeaturePack~~~~0.0.1.0" };
        v.push(format!("this Windows has no H.264 decoder ({e}). An administrator runs this, then restarts the computer: {how}"));
    }
    if !on {
        return v;
    }
    match wall() {
        Wall::Open => {}
        Wall::Blocked => v.push(format!("a rule in the Windows firewall blocks this program ({}). An administrator removes that rule in Windows Defender Firewall, Inbound Rules", exe())),
        Wall::Closed if !trouble.is_empty() => v.push(trouble.into()),
        Wall::Closed => v.push(format!("the Windows firewall keeps the Mac out, and this agent has no administrator rights to change that. An administrator runs: netsh {}", add_args(&exe()).join(" "))),
    }
    v
}

/// A new file that only this agent's own account can open.
pub(super) fn create_private(p: &Path) -> std::io::Result<File> {
    use std::os::windows::ffi::OsStrExt;
    let sid = crate::runas::own_sid().map_err(std::io::Error::other)?;
    // Protected: nothing comes down from the folder.
    let sddl = super::display::wide(&format!("D:P(A;;FA;;;{sid})"));
    let name: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        let mut sd = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let h = CreateFileW(name.as_ptr(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, std::ptr::null_mut());
        let e = std::io::Error::last_os_error();
        LocalFree(sd);
        if h == INVALID_HANDLE_VALUE {
            return Err(e);
        }
        Ok(File::from_raw_handle(h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_is_for_this_program_its_ports_and_the_local_network() {
        assert_eq!(
            add_args(r"C:\Program Files\IT-AI\it-ai.exe").join(" "),
            r#"advfirewall firewall add rule name="IT-AI extra screen" dir=in action=allow program="C:\Program Files\IT-AI\it-ai.exe" protocol=TCP localport=8768-8777 remoteip=localsubnet profile=any"#
        );
    }

    #[test]
    fn what_the_firewalls_rules_mean() {
        let me = r"C:\Program Files\IT-AI\it-ai.exe";
        let rule = |action: &str, app: &str, name: &str, more: &str| format!("v2.31|Action={action}|Active=TRUE|Dir=In|Protocol=6|LPort2_10=8768-8777|App={app}|Name={name}|{more}");
        let of = |v: Vec<String>| judge(v.into_iter(), me);
        assert_eq!(of(vec![]), Wall::Closed);
        assert_eq!(of(vec![rule("Allow", r"c:\program files\it-ai\IT-AI.EXE", RULE, "")]), Wall::Open);
        assert_eq!(of(vec![rule("Allow", r"C:\old\it-ai.exe", RULE, "")]), Wall::Closed, "an older file's");
        assert_eq!(of(vec![rule("Allow", me, RULE, ""), rule("Block", me, "it-ai.exe", "")]), Wall::Blocked);
        assert_eq!(of(vec![rule("Block", me, "it-ai.exe", "").replace("Active=TRUE", "Active=FALSE")]), Wall::Closed);
    }

    #[test]
    fn a_private_file_is_this_accounts_alone() {
        let p = std::env::temp_dir().join(format!("it-ai-private-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::io::Write::write_all(&mut create_private(&p).unwrap(), b"x").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        let o = std::process::Command::new("icacls").arg(&p).output().unwrap();
        let t = String::from_utf8_lossy(&o.stdout).into_owned();
        assert_eq!(t.matches(":(").count(), 1, "{t}");
        assert!(create_private(&p).is_err(), "never one that is there");
        std::fs::remove_file(&p).unwrap();
    }
}
