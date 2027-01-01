// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Profinet DCP "Identify" — the layer-2 way to find Siemens/Profinet gear and read its station
//! name, vendor/device id and device type, with no login and no IP. EtherType 0x8892 to the
//! multicast 01:0e:cf:00:00:00; devices answer with their identity. It reads nothing of the
//! process, only what each device says it is. The live sweep is Linux-only (a raw AF_PACKET
//! socket); `parse_identify` is pure and parses one answer frame.

use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// All 01:0e:cf:00:00:00 — the "PNDCP Multicast" address every Profinet device listens on.
const DCP_MULTICAST: [u8; 6] = [0x01, 0x0e, 0xcf, 0x00, 0x00, 0x00];

/// What one Profinet device said of itself in a DCP Identify-Ok response.
#[derive(Debug, Clone)]
pub struct Device {
    pub mac: String,
    pub name_of_station: String,
    pub vendor_id: u16,
    pub device_id: u16,
    pub device_role: u8,
    /// The human device-type string, e.g. "S7-1200".
    pub device_vendor_value: String,
    pub ip: Option<Ipv4Addr>,
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string()
}

fn mac_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

/// Parse one Ethernet II frame carrying a DCP Identify-Ok response. Layout:
/// Ethernet (dst6 src6 ethertype2 == 0x8892), Profinet FrameID 2 (0xFEFF for a DCP identify
/// response), DCP header (ServiceID=5, ServiceType=1, Xid4, Reserved2, DCPDataLength2), then the
/// DCP blocks. Each block = Option(1) SubOption(1) DCPBlockLength(2) Value; IP (option 1) and
/// Device (option 2) blocks put a 2-byte BlockInfo at the front of the value, counted in the
/// length. Each block is padded to an even length (the pad is not counted).
pub fn parse_identify(frame: &[u8]) -> Option<Device> {
    // Ethernet II header: dst(6) src(6) ethertype(2).
    let ethertype = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
    if ethertype != 0x8892 {
        return None;
    }
    let mac = mac_str(frame.get(6..12)?);

    // Profinet FrameID: 0xFEFF is the DCP identify response (0xFEFE is the request).
    let pn = frame.get(14..)?;
    if u16::from_be_bytes([*pn.first()?, *pn.get(1)?]) != 0xFEFF {
        return None;
    }

    // DCP header: ServiceID(1) ServiceType(1) Xid(4) Reserved(2) DCPDataLength(2).
    let dcp = pn.get(2..)?;
    let (service_id, service_type) = (*dcp.first()?, *dcp.get(1)?);
    // ServiceID 5 = Identify, ServiceType 1 = response (success).
    if service_id != 5 || service_type != 1 {
        return None;
    }
    let data_len = u16::from_be_bytes([*dcp.get(8)?, *dcp.get(9)?]) as usize;
    let blocks = dcp.get(10..10 + data_len)?;

    let mut d = Device {
        mac,
        name_of_station: String::new(),
        vendor_id: 0,
        device_id: 0,
        device_role: 0,
        device_vendor_value: String::new(),
        ip: None,
    };
    let mut at = 0;
    while at + 4 <= blocks.len() {
        let option = blocks[at];
        let sub = blocks[at + 1];
        let block_len = u16::from_be_bytes([blocks[at + 2], blocks[at + 3]]) as usize;
        let Some(block) = blocks.get(at + 4..at + 4 + block_len) else { break };
        // IP and Device blocks carry a 2-byte BlockInfo before the value; others do not.
        let value = if (option == 1 || option == 2) && block.len() >= 2 { &block[2..] } else { block };
        match (option, sub) {
            // Device properties (option 2).
            (2, 1) => d.device_vendor_value = text(value), // DeviceVendorValue / type string
            (2, 2) => d.name_of_station = text(value),     // NameOfStation
            (2, 3) if value.len() >= 4 => {
                d.vendor_id = u16::from_be_bytes([value[0], value[1]]);
                d.device_id = u16::from_be_bytes([value[2], value[3]]);
            }
            (2, 4) if !value.is_empty() => d.device_role = value[0], // DeviceRole
            // IP parameter (option 1 sub 2): IP, subnet, gateway.
            (1, 2) if value.len() >= 4 => d.ip = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3])),
            _ => {}
        }
        // Advance past the block and its even-length padding byte.
        at += 4 + block_len + (block_len & 1);
    }

    // A real Identify-Ok names the device somehow; ignore an answer that says nothing.
    if d.name_of_station.is_empty() && d.device_vendor_value.is_empty() && d.vendor_id == 0 {
        return None;
    }
    Some(d)
}

/// The DCP Identify-All request frame: multicast, FrameID 0xFEFE, ServiceID=5 ServiceType=0, one
/// "All selector" block (option 0xFF sub 0xFF, length 0). Padded to the 60-byte Ethernet minimum.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn identify_all_request(src: [u8; 6]) -> Vec<u8> {
    let mut f = Vec::with_capacity(60);
    f.extend_from_slice(&DCP_MULTICAST); // destination
    f.extend_from_slice(&src); // source
    f.extend_from_slice(&0x8892u16.to_be_bytes()); // EtherType: Profinet
    f.extend_from_slice(&0xFEFEu16.to_be_bytes()); // FrameID: DCP identify request
    f.push(5); // ServiceID: Identify
    f.push(0); // ServiceType: request
    f.extend_from_slice(&1u32.to_be_bytes()); // Xid
    f.extend_from_slice(&0x0080u16.to_be_bytes()); // ResponseDelayFactor (spread the answers)
    f.extend_from_slice(&4u16.to_be_bytes()); // DCPDataLength: one 4-byte block
    f.push(0xFF); // Option: All selector
    f.push(0xFF); // SubOption: All
    f.extend_from_slice(&0u16.to_be_bytes()); // DCPBlockLength: 0
    if f.len() < 60 {
        f.resize(60, 0);
    }
    f
}

/// Sweep one interface for Profinet devices: send a DCP Identify-All and collect the Identify-Ok
/// answers for `timeout`, deduped by MAC. Needs a raw socket (CAP_NET_RAW / root); returns empty
/// if it cannot open one.
#[cfg(target_os = "linux")]
pub fn identify(iface: &str, timeout: Duration) -> Vec<Device> {
    use std::time::Instant;

    const ETH_P_PROFINET: u16 = 0x8892;

    let Some(src_mac) = iface_mac(iface) else { return Vec::new() };
    let Ok(cname) = std::ffi::CString::new(iface) else { return Vec::new() };
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        return Vec::new();
    }

    // Raw AF_PACKET socket that receives only Profinet frames.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, (ETH_P_PROFINET.to_be()) as libc::c_int) };
    if fd < 0 {
        return Vec::new();
    }
    // Close the socket however we leave this function.
    struct Fd(libc::c_int);
    impl Drop for Fd {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let _guard = Fd(fd);

    unsafe {
        // Bind to the interface.
        let mut a: libc::sockaddr_ll = std::mem::zeroed();
        a.sll_family = libc::AF_PACKET as u16;
        a.sll_protocol = ETH_P_PROFINET.to_be();
        a.sll_ifindex = ifindex as i32;
        if libc::bind(fd, &a as *const _ as *const libc::sockaddr, std::mem::size_of_val(&a) as u32) != 0 {
            return Vec::new();
        }
        // A short receive timeout so the collect loop can watch the overall deadline.
        let tv = libc::timeval { tv_sec: 0, tv_usec: 200_000 as libc::suseconds_t };
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of_val(&tv) as u32);

        // Send the Identify-All request to the multicast address.
        let req = identify_all_request(src_mac);
        let mut dst: libc::sockaddr_ll = std::mem::zeroed();
        dst.sll_family = libc::AF_PACKET as u16;
        dst.sll_protocol = ETH_P_PROFINET.to_be();
        dst.sll_ifindex = ifindex as i32;
        dst.sll_halen = 6;
        dst.sll_addr[..6].copy_from_slice(&DCP_MULTICAST);
        let _ = libc::sendto(fd, req.as_ptr() as *const libc::c_void, req.len(), 0, &dst as *const _ as *const libc::sockaddr, std::mem::size_of_val(&dst) as u32);
    }

    // Collect answers until the deadline, deduping by MAC.
    let deadline = Instant::now() + timeout;
    let mut out: Vec<Device> = Vec::new();
    let mut buf = [0u8; 1522];
    while Instant::now() < deadline {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n <= 0 {
            // A receive timeout (EAGAIN) or a transient error: keep waiting out the deadline.
            continue;
        }
        if let Some(d) = parse_identify(&buf[..n as usize]) {
            if !out.iter().any(|x| x.mac == d.mac) {
                out.push(d);
            }
        }
    }
    out
}

/// The interface's own hardware address, from /sys (as getifaddrs/net reads it elsewhere).
#[cfg(target_os = "linux")]
pub(crate) fn iface_mac(iface: &str) -> Option<[u8; 6]> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{iface}/address")).ok()?;
    let mut mac = [0u8; 6];
    let mut parts = s.trim().split(':');
    for b in mac.iter_mut() {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(mac)
}

/// No raw socket off Linux (DCP is layer-2 only): nothing to sweep.
#[cfg(not(target_os = "linux"))]
pub fn identify(_: &str, _: Duration) -> Vec<Device> {
    Vec::new()
}

/// A maker's name for the few vendor ids worth hardcoding; DCP carries no firmware.
pub fn vendor_name(vendor_id: u16) -> &'static str {
    match vendor_id {
        0x002A => "Siemens",
        _ => "",
    }
}

/// Fold a discovered device into a `Found`, like the other protocol probes.
pub fn add_to(d: &Device, f: &mut super::Found) {
    f.add("profinet", vendor_name(d.vendor_id), &d.device_vendor_value, "");
}

// ───────────────────────── discovery cache ─────────────────────────
// A DCP sweep (netscan::discover) is the one place that sends the layer-2 Identify, once for a
// whole segment. Its answers are cached here so the per-host fingerprint (fingerprint.rs), which
// runs by IP and cannot open a raw socket of its own, can still name a Siemens/Profinet host.

/// How long a swept identity stays usable — long enough for the identify calls a console makes
/// right after a discovery, short enough not to vouch for a device that has since gone.
const CACHE_TTL: Duration = Duration::from_secs(600);

static CACHE: Mutex<Vec<(Instant, Device)>> = Mutex::new(Vec::new());

/// Replace the cache with the devices the latest sweep heard.
pub fn remember(devices: &[Device]) {
    if let Ok(mut c) = CACHE.lock() {
        let now = Instant::now();
        c.clear();
        c.extend(devices.iter().cloned().map(|d| (now, d)));
    }
}

/// Fold a cached DCP identity for `ip` into a `Found` — maker, device type and station name —
/// when a recent sweep saw a device at that address. First-wins, like every other probe.
pub fn from_cache(ip: Ipv4Addr, f: &mut super::Found) {
    let Ok(c) = CACHE.lock() else { return };
    let now = Instant::now();
    if let Some((_, d)) = c.iter().find(|(t, d)| now.duration_since(*t) < CACHE_TTL && d.ip == Some(ip)) {
        add_to(d, f);
        if f.name.is_empty() && !d.name_of_station.is_empty() {
            f.name = d.name_of_station.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One DCP block: header, BlockInfo, value, and a pad byte when the length is odd.
    fn block(option: u8, sub: u8, info: u16, value: &[u8]) -> Vec<u8> {
        let mut b = vec![option, sub];
        let len = 2 + value.len();
        b.extend_from_slice(&(len as u16).to_be_bytes());
        b.extend_from_slice(&info.to_be_bytes());
        b.extend_from_slice(value);
        if len & 1 == 1 {
            b.push(0); // pad to an even length
        }
        b
    }

    /// A synthetic Identify-Ok from a Siemens S7-1200 at 00:1b:1b:11:22:33.
    fn identify_ok() -> Vec<u8> {
        let mut blocks = Vec::new();
        blocks.extend(block(2, 2, 0, b"plc1")); // NameOfStation
        blocks.extend(block(2, 1, 0, b"S7-1200")); // DeviceVendorValue (odd length → padded)
        blocks.extend(block(2, 3, 0, &[0x00, 0x2a, 0x0a, 0x01])); // VendorID 0x002A, DeviceID 0x0A01
        blocks.extend(block(2, 4, 0, &[0x01, 0x00])); // DeviceRole = IO device
        blocks.extend(block(1, 2, 1, &[192, 168, 0, 1, 255, 255, 255, 0, 192, 168, 0, 254])); // IP

        let mut f = Vec::new();
        f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // dst (ignored)
        f.extend_from_slice(&[0x00, 0x1b, 0x1b, 0x11, 0x22, 0x33]); // src = device MAC
        f.extend_from_slice(&0x8892u16.to_be_bytes()); // EtherType
        f.extend_from_slice(&0xFEFFu16.to_be_bytes()); // FrameID: DCP identify response
        f.push(5); // ServiceID: Identify
        f.push(1); // ServiceType: response success
        f.extend_from_slice(&0x1234_5678u32.to_be_bytes()); // Xid
        f.extend_from_slice(&[0, 0]); // Reserved
        f.extend_from_slice(&(blocks.len() as u16).to_be_bytes()); // DCPDataLength
        f.extend_from_slice(&blocks);
        f
    }

    #[test]
    fn reads_an_s7_1200() {
        let d = parse_identify(&identify_ok()).expect("a device");
        assert_eq!(d.mac, "00:1b:1b:11:22:33");
        assert_eq!(d.name_of_station, "plc1");
        assert_eq!(d.device_vendor_value, "S7-1200");
        assert_eq!(d.vendor_id, 0x002A);
        assert_eq!(d.device_id, 0x0A01);
        assert_eq!(d.device_role, 1);
        assert_eq!(d.ip, Some(Ipv4Addr::new(192, 168, 0, 1)));

        let mut found = super::super::Found::default();
        add_to(&d, &mut found);
        assert_eq!(found.maker, "Siemens");
        assert_eq!(found.model, "S7-1200");
        assert!(found.sources.contains(&"profinet"));
    }

    #[test]
    fn rejects_the_wrong_frames() {
        // Wrong EtherType.
        let mut f = identify_ok();
        (f[12], f[13]) = (0x08, 0x00);
        assert!(parse_identify(&f).is_none());
        // A request FrameID, not a response.
        let mut f = identify_ok();
        (f[14], f[15]) = (0xFE, 0xFE);
        assert!(parse_identify(&f).is_none());
        // ServiceType of a request (byte after ServiceID at offset 16).
        let mut f = identify_ok();
        f[17] = 0;
        assert!(parse_identify(&f).is_none());
    }

    #[test]
    fn cut_frames_do_not_panic() {
        let full = identify_ok();
        for n in 0..full.len() {
            let _ = parse_identify(&full[..n]);
        }
    }

    #[test]
    fn request_frame_is_well_formed() {
        let r = identify_all_request([0xaa; 6]);
        assert_eq!(&r[0..6], &DCP_MULTICAST); // multicast destination
        assert_eq!(&r[6..12], &[0xaa; 6]); // our source MAC
        assert_eq!(&r[12..14], &0x8892u16.to_be_bytes()); // EtherType
        assert_eq!(&r[14..16], &0xFEFEu16.to_be_bytes()); // DCP identify request
        assert_eq!(r[16], 5); // ServiceID
        assert_eq!(r[17], 0); // ServiceType: request
        assert_eq!(&r[24..26], &4u16.to_be_bytes()); // DCPDataLength
        assert_eq!(&r[26..30], &[0xff, 0xff, 0x00, 0x00]); // All selector block
        assert!(r.len() >= 60); // padded to the Ethernet minimum
    }
}
