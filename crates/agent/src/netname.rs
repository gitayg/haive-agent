// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Which network this device is on (agent 3.49.0): one line in front of the address table the
//! periodic analysis already sends, `#net<TAB>router<TAB>interface<TAB>Wi-Fi name`. The table
//! has the router's hardware address, which is what tells two networks with the same private
//! addresses apart.
//!
//! The Wi-Fi name is of the interface the default route uses, and empty on a cable or where the
//! system does not tell a service (recent macOS hides it; Windows may want location turned on).

use crate::http::netcheck::{gateway, quiet};

/// The address table with the network in front of it.
pub fn report(table: &str) -> String {
    let Some((ip, iface)) = gateway() else { return table.to_string() };
    let name = clean(&wifi(&iface).unwrap_or_default());
    format!("#net\t{ip}\t{}\t{name}\n{table}", clean(&iface))
}

/// The Wi-Fi network name (SSID) of the default-route interface, or None on a cable or
/// where the system withholds it. Used to scope active discovery to admin-allowed Wi-Fi.
pub fn current_ssid() -> Option<String> {
    let (_, iface) = gateway()?;
    let s = clean(&wifi(&iface)?);
    (!s.is_empty()).then_some(s)
}

/// The table alone, as each system prints it.
pub fn table() -> String {
    let t = if cfg!(target_os = "linux") { quiet("ip", &["neigh"]) } else { quiet("arp", &["-a"]) };
    t.unwrap_or_default().trim().to_string()
}

/// A network name is up to 32 bytes of anything.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(64).collect::<String>().trim().to_string()
}

#[cfg(target_os = "linux")]
fn wifi(iface: &str) -> Option<String> {
    let dir = std::path::Path::new("/sys/class/net").join(iface);
    if !dir.join("wireless").exists() && !dir.join("phy80211").exists() {
        return None;
    }
    let some = |s: String| (!s.trim().is_empty()).then(|| s.trim().to_string());
    // Whichever is installed. A user's PATH often lacks sbin.
    ["iwgetid", "/usr/sbin/iwgetid", "/sbin/iwgetid"].iter().find_map(|c| some(quiet(c, &[iface, "-r"])?))
        .or_else(|| ["iw", "/usr/sbin/iw", "/sbin/iw"].iter().find_map(|c| ssid_line(&quiet(c, &["dev", iface, "link"])?)))
        .or_else(|| nmcli_ssid(&quiet("nmcli", &["-t", "-f", "active,ssid", "dev", "wifi", "list", "ifname", iface, "--rescan", "no"])?))
}

#[cfg(target_os = "macos")]
fn wifi(iface: &str) -> Option<String> {
    ssid_line(&quiet("ipconfig", &["getsummary", iface])?)
        .or_else(|| Some(quiet("networksetup", &["-getairportnetwork", iface])?.lines().next()?.strip_prefix("Current Wi-Fi Network: ")?.trim().to_string()))
}

/// Windows names the default route's interface by its address. A virtual switch on the Wi-Fi card
/// has the card's hardware address, so that is what the two are matched by.
#[cfg(windows)]
fn wifi(iface: &str) -> Option<String> {
    let mac = mac_of(&quiet("ipconfig", &["/all"])?, iface)?;
    windows_ssid(&quiet("netsh", &["wlan", "show", "interfaces"])?, &mac)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn wifi(_: &str) -> Option<String> {
    None
}

/// `SSID: name` (`iw dev … link`) or `SSID : name` (`ipconfig getsummary`).
#[cfg_attr(windows, allow(dead_code))]
fn ssid_line(out: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let v = v.trim();
        (k.trim() == "SSID" && !v.is_empty() && v != "<redacted>").then(|| v.to_string())
    })
}

/// `yes:name`, with `\:` for a colon in the name.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nmcli_ssid(out: &str) -> Option<String> {
    let v = out.lines().find_map(|l| l.strip_prefix("yes:"))?.replace("\\:", ":").replace("\\\\", "\\");
    (!v.is_empty()).then_some(v)
}

/// A hardware address in the way both commands can be compared: `aabbccddeeff`.
#[cfg_attr(not(windows), allow(dead_code))]
fn mac(t: &str) -> Option<String> {
    let t = t.trim();
    let p: Vec<&str> = t.split(['-', ':']).collect();
    (p.len() == 6 && p.iter().all(|x| x.len() == 2 && x.bytes().all(|b| b.is_ascii_hexdigit()))).then(|| p.concat().to_lowercase())
}

/// The hardware address in the block of `ipconfig /all` that has `addr`. Labels are translated,
/// so only shapes are used: a block starts at a line that is not indented.
#[cfg_attr(not(windows), allow(dead_code))]
fn mac_of(out: &str, addr: &str) -> Option<String> {
    let (mut m, mut hit) = (None, false);
    for l in out.lines().chain(["end"]) {
        if !l.trim().is_empty() && !l.starts_with([' ', '\t']) {
            if hit && m.is_some() {
                return m;
            }
            (m, hit) = (None, false);
        }
        let Some((_, v)) = l.split_once(" : ") else { continue };
        m = m.or_else(|| mac(v));
        // `192.168.1.204(Preferred)`
        hit |= v.trim().split('(').next() == Some(addr);
    }
    None
}

/// The SSID of the card with this hardware address in `netsh wlan show interfaces`, where the
/// card's address comes before its network. "SSID" is not translated.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_ssid(out: &str, card: &str) -> Option<String> {
    let mut on = false;
    for l in out.lines() {
        let Some((k, v)) = l.split_once(" : ") else { continue };
        if k.trim() == "SSID" && on {
            return Some(v.trim().to_string()).filter(|v| !v.is_empty());
        }
        if !k.contains("BSSID") {
            if let Some(m) = mac(v) {
                on = m == card;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wifi_name_is_read_from_what_each_system_prints() {
        assert_eq!(ssid_line("Connected to 30:23:03:35:61:c3 (on wlp0)\n\tSSID: Home: 5G\n\tfreq: 5180\n").as_deref(), Some("Home: 5G"));
        assert_eq!(ssid_line("Not connected.\n"), None);
        assert_eq!(ssid_line("  BSSID : <redacted>\n  SSID : <redacted>\n"), None);
        assert_eq!(ssid_line("  BSSID : 1:2\n  SSID : Office\n").as_deref(), Some("Office"));
        assert_eq!(nmcli_ssid("no:Other\nyes:My\\:Net\n").as_deref(), Some("My:Net"));
        assert_eq!(nmcli_ssid("no:Other\n"), None);
    }

    #[test]
    fn on_windows_the_card_is_found_through_a_virtual_switch() {
        let ip = "\r\nWindows IP Configuration\r\n\r\n   Host Name . . . : X\r\n\r\nEthernet adapter Ethernet:\r\n\r\n   Physical Address. . . : 00-11-22-33-44-55\r\n   IPv4 Address. . . : 10.0.0.5(Preferred) \r\n\r\nEthernet adapter vEthernet (extsw):\r\n\r\n   Physical Address. . . : 6C-F6-DA-67-57-69\r\n   IPv4 Address. . . : 192.168.1.204(Preferred) \r\n   Default Gateway . . . : 192.168.1.1\r\n";
        assert_eq!(mac_of(ip, "192.168.1.204").as_deref(), Some("6cf6da675769"));
        assert_eq!(mac_of(ip, "192.168.1.20"), None);
        let w = "    Name                   : Wi-Fi\r\n    Physical address       : 6c:f6:da:67:57:69\r\n    State                  : connected\r\n    SSID                   : Home\r\n    AP BSSID               : 30:23:03:35:61:c3\r\n";
        assert_eq!(windows_ssid(w, "6cf6da675769").as_deref(), Some("Home"));
        // On a cable while the Wi-Fi card is on some other network.
        assert_eq!(windows_ssid(w, "001122334455"), None);
    }

    #[test]
    fn the_line_cannot_be_broken_by_a_name() {
        assert_eq!(clean("a\tb\nc "), "abc");
        let r = report("192.168.1.1 dev eth0 lladdr 3c:5a:b4:00:00:01 REACHABLE");
        assert!(r.ends_with("REACHABLE"));
        assert!(!r.starts_with("#net") || r.lines().next().unwrap().split('\t').count() == 4);
    }
}
