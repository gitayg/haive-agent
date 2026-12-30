// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The computer's own maker, model and BIOS version, and the exact version of its system, sent with every check-in (3.63.0). Read from
//! what the system already has, without administrator rights. Its serial number is not read.

use serde_json::{json, Value};

/// `{maker, model, bios, bios_date}` with what is known, or `None`.
pub fn report() -> Option<Value> {
    let [maker, model, family, bios, date] = read();
    tell(&maker, &model, &family, &bios, &date)
}

fn tell(maker: &str, model: &str, family: &str, bios: &str, date: &str) -> Option<Value> {
    let (maker, model, family) = (known(maker), known(model), known(family));
    // Lenovo's product name is an order number (21CBCTO1WW); the name people know is the family.
    let model = match (maker.to_lowercase().contains("lenovo"), family.is_empty(), model.is_empty()) {
        (true, false, false) if family != model => format!("{family} ({model})"),
        (true, false, true) => family,
        _ => model,
    };
    let v: serde_json::Map<String, Value> =
        [("maker", maker), ("model", model), ("bios", known(bios)), ("bios_date", known(date))].into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_string(), json!(v))).collect();
    (!v.is_empty()).then_some(Value::Object(v))
}

/// The exact version of the system, which its name leaves out: "24H2, build 26100.4652" on
/// Windows, the kernel on Linux. A Mac's name has it.
pub fn os_build() -> Option<String> {
    #[cfg(windows)]
    {
        let k = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion").ok()?;
        let text = |n: &str| k.get_value::<String, _>(n).unwrap_or_default();
        windows_build(&text("DisplayVersion"), &text("CurrentBuildNumber"), k.get_value::<u32, _>("UBR").ok())
    }
    #[cfg(target_os = "macos")]
    {
        None
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        sysinfo::System::kernel_version().map(|k| format!("kernel {k}"))
    }
}

/// Windows before 20H2 has no `DisplayVersion`. `ubr` is the monthly update's number.
#[cfg(any(windows, test))]
fn windows_build(release: &str, build: &str, ubr: Option<u32>) -> Option<String> {
    let build = Some(build.trim()).filter(|b| !b.is_empty()).map(|b| ubr.map_or(format!("build {b}"), |u| format!("build {b}.{u}")));
    let l: Vec<String> = [Some(release.trim().to_string()).filter(|r| !r.is_empty()), build].into_iter().flatten().collect();
    (!l.is_empty()).then(|| l.join(", "))
}

/// Boards sold without a name have these words in its place.
fn known(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).take(80).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ");
    let l = s.to_lowercase();
    let filler = ["to be filled by o.e.m.", "system product name", "system manufacturer", "system version", "default string", "not applicable", "not specified", "unknown", "none", "n/a", "o.e.m.", "oem", "invalid"];
    if filler.contains(&l.as_str()) { String::new() } else { s }
}

#[cfg(windows)]
fn read() -> [String; 5] {
    let k = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey(r"HARDWARE\DESCRIPTION\System\BIOS").ok();
    ["SystemManufacturer", "SystemProductName", "SystemFamily", "BIOSVersion", "BIOSReleaseDate"].map(|n| k.as_ref().and_then(|k| k.get_value::<String, _>(n).ok()).unwrap_or_default())
}

#[cfg(target_os = "macos")]
fn read() -> [String; 5] {
    let model = std::process::Command::new("/usr/sbin/sysctl").args(["-n", "hw.model"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    ["Apple".into(), model, String::new(), String::new(), String::new()]
}

#[cfg(not(any(windows, target_os = "macos")))]
fn read() -> [String; 5] {
    let mut v = ["sys_vendor", "product_name", "product_version", "bios_version", "bios_date"].map(|n| std::fs::read_to_string(format!("/sys/class/dmi/id/{n}")).unwrap_or_default());
    if v[1].trim().is_empty() {
        // Boards without a BIOS: "Raspberry Pi 5 Model B Rev 1.0".
        v[1] = std::fs::read_to_string("/proc/device-tree/model").unwrap_or_default().trim_end_matches('\0').to_string();
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exact_windows_version() {
        assert_eq!(windows_build("24H2", "26100", Some(4652)).as_deref(), Some("24H2, build 26100.4652"));
        assert_eq!(windows_build("", "17763", None).as_deref(), Some("build 17763"));
        assert_eq!(windows_build("", "", Some(1)), None);
    }

    #[test]
    fn maker_model_and_bios_without_filler() {
        assert_eq!(tell("Microsoft Corporation", "Surface Laptop, 7th Edition", "Surface", "160.2.235", "01/02/2026"), Some(json!({"maker": "Microsoft Corporation", "model": "Surface Laptop, 7th Edition", "bios": "160.2.235", "bios_date": "01/02/2026"})));
        assert_eq!(tell("LENOVO", "21CBCTO1WW", "ThinkPad X1 Carbon Gen 10\n", "N3AET80W (1.45 )", "").unwrap()["model"], "ThinkPad X1 Carbon Gen 10 (21CBCTO1WW)");
        assert_eq!(tell("To Be Filled By O.E.M.", "System Product Name", "Default string", " ", ""), None);
        assert_eq!(tell("", "Raspberry Pi 5 Model B Rev 1.0", "", "", ""), Some(json!({"model": "Raspberry Pi 5 Model B Rev 1.0"})));
    }
}
