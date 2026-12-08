// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Disks and temperatures for the monitor's side panel (agent 3.35.0).

use std::collections::HashSet;

/// One drive: space and the read/write rate since the last sample.
#[derive(Debug, Clone, PartialEq)]
pub struct Drive {
    pub name: String,
    pub mount: String,
    pub fs: String,
    /// SSD | HDD | "" (unknown)
    pub kind: &'static str,
    pub removable: bool,
    pub total: u64,
    pub avail: u64,
    pub read_bps: u64,
    pub write_bps: u64,
}

impl Drive {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name, "mount": self.mount, "fs": self.fs, "kind": self.kind, "removable": self.removable,
            "total": self.total, "avail": self.avail, "read_bps": self.read_bps, "write_bps": self.write_bps,
        })
    }
}

/// Mounts that are not drives a person thinks of: snap images, overlays, memory file systems,
/// and macOS's system volumes (its Data volume is the one with the user's files).
pub fn shown(mount: &str, fs: &str) -> bool {
    const SKIP_FS: &[&str] = &["squashfs", "overlay", "tmpfs", "devtmpfs", "ramfs", "autofs", "fuse.snapfuse", "nullfs", "devfs"];
    if SKIP_FS.contains(&fs.to_ascii_lowercase().as_str()) {
        return false;
    }
    if mount.starts_with("/snap/") || mount.starts_with("/var/snap/") || mount.starts_with("/run/") || mount.starts_with("/private/var/vm") {
        return false;
    }
    !(mount.starts_with("/System/Volumes/") && mount != "/System/Volumes/Data")
}

/// The drives to show, one row per device (a device mounted twice shows once, at its shortest
/// mount point), system drive first, then by mount point.
pub fn drives(disks: &sysinfo::Disks, secs: Option<f64>) -> Vec<Drive> {
    let rate = |n: u64| secs.map(|s| (n as f64 / s) as u64).unwrap_or(0);
    let mut v: Vec<Drive> = disks
        .list()
        .iter()
        .map(|d| {
            let u = d.usage();
            Drive {
                name: d.name().to_string_lossy().into_owned(),
                mount: d.mount_point().display().to_string(),
                fs: d.file_system().to_string_lossy().into_owned(),
                kind: match d.kind() {
                    sysinfo::DiskKind::SSD => "SSD",
                    sysinfo::DiskKind::HDD => "HDD",
                    _ => "",
                },
                removable: d.is_removable(),
                total: d.total_space(),
                avail: d.available_space(),
                read_bps: rate(u.read_bytes),
                write_bps: rate(u.written_bytes),
            }
        })
        .filter(|d| d.total > 0 && shown(&d.mount, &d.fs))
        .collect();
    tidy(&mut v);
    v
}

/// One row per device name (shortest mount point wins), the system drive first.
pub fn tidy(v: &mut Vec<Drive>) {
    v.sort_by(|a, b| a.mount.len().cmp(&b.mount.len()).then(a.mount.cmp(&b.mount)));
    let mut seen = HashSet::new();
    v.retain(|d| d.name.is_empty() || seen.insert(d.name.clone()));
    let system = |m: &str| m == "/" || m.eq_ignore_ascii_case("C:\\");
    v.sort_by(|a, b| system(&b.mount).cmp(&system(&a.mount)).then(a.mount.cmp(&b.mount)));
}

/// One temperature sensor, in °C.
#[derive(Debug, Clone, PartialEq)]
pub struct Temp {
    pub label: String,
    pub c: f32,
    pub critical: Option<f32>,
}

/// The readable sensors, hottest first.
pub fn temps(comps: &sysinfo::Components) -> Vec<Temp> {
    let mut v: Vec<Temp> = comps
        .list()
        .iter()
        .filter_map(|c| {
            let t = c.temperature()?;
            // A sensor that reads nothing real (0, negative, or absurd) is left out.
            (t.is_finite() && t > 1.0 && t < 150.0).then(|| Temp { label: c.label().to_string(), c: t.round(), critical: c.critical().filter(|x| x.is_finite() && *x > 1.0) })
        })
        .collect();
    sort_temps(&mut v);
    v
}

pub fn sort_temps(v: &mut [Temp]) {
    v.sort_by(|a, b| b.c.partial_cmp(&a.c).unwrap_or(std::cmp::Ordering::Equal).then(a.label.cmp(&b.label)));
}

impl Temp {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({"label": self.label, "c": self.c, "critical": self.critical})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str, mount: &str, fs: &str) -> Drive {
        Drive { name: name.into(), mount: mount.into(), fs: fs.into(), kind: "SSD", removable: false, total: 100, avail: 50, read_bps: 0, write_bps: 0 }
    }

    #[test]
    fn only_real_drives_show_once_each_system_drive_first() {
        assert!(!shown("/snap/core22/1380", "squashfs"));
        assert!(!shown("/var/snap/x", "ext4"));
        assert!(!shown("/run/user/1000", "tmpfs"));
        assert!(!shown("/System/Volumes/Preboot", "apfs"));
        assert!(shown("/System/Volumes/Data", "apfs"));
        assert!(shown("/", "ext4") && shown("D:\\", "NTFS") && shown("/media/usb", "vfat"));
        let mut v = vec![d("/dev/nvme0n1p2", "/var/lib/docker", "ext4"), d("/dev/sdb1", "/media/usb", "vfat"), d("/dev/nvme0n1p1", "/boot/efi", "vfat"), d("/dev/nvme0n1p2", "/", "ext4")];
        tidy(&mut v);
        let m: Vec<&str> = v.iter().map(|x| x.mount.as_str()).collect();
        assert_eq!(m, ["/", "/boot/efi", "/media/usb"]);
        let mut w = vec![d("Data", "D:\\", "NTFS"), d("Windows", "C:\\", "NTFS")];
        tidy(&mut w);
        assert_eq!(w[0].mount, "C:\\");
        assert_eq!(w[0].json()["fs"], "NTFS");
    }

    #[test]
    fn hottest_sensor_first() {
        let t = |l: &str, c: f32| Temp { label: l.into(), c, critical: None };
        let mut v = vec![t("acpitz", 40.0), t("Package id 0", 71.0), t("nvme Composite", 48.0), t("Core 0", 71.0)];
        sort_temps(&mut v);
        let l: Vec<&str> = v.iter().map(|x| x.label.as_str()).collect();
        assert_eq!(l, ["Core 0", "Package id 0", "nvme Composite", "acpitz"]);
    }
}
