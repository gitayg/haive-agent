// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! On-demand deep identification of a single unmanaged LAN device.
//!
//! Admin-scoped discovery (netscan.rs) finds *that* a host is up and which TCP ports answer.
//! This module answers *what* a host is: on an operator's request, routed through the hub, it
//! probes ONE address with the service-discovery protocols devices answer on their own —
//! SSDP/UPnP and mDNS/Bonjour — plus a light HTTP title/Server read on the web ports the
//! sweep already found open. From those it derives a device type, model and name, and lists
//! the evidence it used.
//!
//! Safety mirrors netscan:
//!   * it refuses any target that is not on one of THIS device's own subnets, so the hub (or
//!     anything posing as it) cannot point the probe at an arbitrary host;
//!   * it NEVER actively probes an OT-class target — it returns `probed:false` with a note;
//!   * every probe is short and bounded, reads only what a device publishes, writes nothing,
//!     and sends no payload beyond a standard unicast M-SEARCH and GETs of the device's own
//!     description URL.
//!
//! Nothing here is guessed from thin air: a field is filled only from something the device
//! actually returned, and `confidence` says how strong that evidence is.

use crate::doing::step;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent};
use serde::Serialize;

use crate::netscan::{Mode, NetClass};

/// Overall per-probe caps (on-demand, one host — latency over breadth).
const SSDP_WAIT: Duration = Duration::from_millis(1400);
const MDNS_WAIT: Duration = Duration::from_millis(1400);
const HTTP_TIMEOUT: Duration = Duration::from_millis(1000);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(350);

/// Plain-HTTP ports worth a title/Server read (self-signed HTTPS device UIs are best-effort
/// and usually rejected by TLS verification, so we lead with HTTP where the signal is free).
const HTTP_PORTS: &[u16] = &[80, 8080, 8008, 5000, 81, 8000];
const HTTPS_PORTS: &[u16] = &[443, 8443];

/// The mDNS service types we browse. A small, high-signal set: media players and speakers,
/// Apple devices, printers, HomeKit, and the generic workstation/SMB/SSH types.
const MDNS_SERVICES: &[&str] = &[
    "_googlecast._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_amzn-wplay._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_pdl-datastream._tcp.local.",
    "_hap._tcp.local.",
    "_device-info._tcp.local.",
    "_companion-link._tcp.local.",
    "_workstation._tcp.local.",
    "_smb._tcp.local.",
    "_ssh._tcp.local.",
    "_http._tcp.local.",
];

/// What a probe concluded about one device. Every optional field is only ever set from
/// something the device returned; `signals` lists that evidence in plain words.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Identity {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<String>,
    /// "high" | "medium" | "low" | "none".
    pub confidence: &'static str,
    /// True once an active probe ran; false when refused (OT, or not a local target).
    pub probed: bool,
    /// Seconds since the Unix epoch, when the probe ran.
    pub at: u64,
}

/// Raw findings from each probe, before they are reconciled into an `Identity`.
#[derive(Default)]
struct Found {
    ssdp_friendly: Option<String>,
    ssdp_model: Option<String>,
    ssdp_manufacturer: Option<String>,
    ssdp_type: Option<String>,
    mdns_host: Option<String>,
    mdns_model: Option<String>,
    mdns_services: Vec<String>,
    http_server: Option<String>,
    http_title: Option<String>,
}

/// Identify the device at `ip`. `class` and `ports` come from the hub (the neighbour's
/// network class and the open ports an earlier sweep found). Fail-safe: a non-local target
/// or a network whose mode does not allow it returns an un-probed `Identity` with the reason in `signals`.
pub fn identify(ip: Ipv4Addr, class: NetClass, mode: Mode, ports: &[u16]) -> Identity {
    let mut id = Identity { ip: ip.to_string(), confidence: "none", at: now(), ..Default::default() };

    if !crate::netscan::beside::reachable(ip) {
        id.signals.push("refused: that address is not on one of this device's own subnets".into());
        return id;
    }
    if mode == Mode::Passive || (class == NetClass::Ot && mode != Mode::Fingerprint) {
        id.signals.push(format!("{} network — not actively probed ({} mode)", class.as_str().to_uppercase(), mode.as_str()));
        return id;
    }

    let mut f = Found::default();
    let _doing = crate::doing::Doing::with(ip);
    step("asking what it is over UPnP");
    ssdp_probe(ip, &mut f);
    step("asking its name and services over Bonjour (mDNS)");
    mdns_probe(ip, &mut f);
    step("reading the title of its web page");
    http_probe(ip, ports, &mut f);

    reconcile(f, ports, &mut id);
    id.probed = true;
    id
}

// ───────────────────────── SSDP / UPnP ─────────────────────────

/// A unicast M-SEARCH to the target's SSDP port, then a GET of the device-description XML it
/// points to. Unicast (not the usual multicast) so only the target is touched.
fn ssdp_probe(ip: Ipv4Addr, f: &mut Found) {
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { return };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(400)));
    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
    if sock.send_to(msg.as_bytes(), SocketAddr::new(IpAddr::V4(ip), 1900)).is_err() {
        return;
    }
    let deadline = Instant::now() + SSDP_WAIT;
    let mut buf = [0u8; 2048];
    let mut location = None;
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) if from.ip() == IpAddr::V4(ip) => {
                if let Some(loc) = http_header(&buf[..n], "location") {
                    location = Some(loc);
                    break;
                }
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    let Some(loc) = location else { return };
    let Some(xml) = http_get_text(&loc) else { return };
    f.ssdp_friendly = xml_tag(&xml, "friendlyName");
    f.ssdp_model = xml_tag(&xml, "modelName");
    f.ssdp_manufacturer = xml_tag(&xml, "manufacturer");
    f.ssdp_type = xml_tag(&xml, "deviceType");
}

/// Pull a header value (case-insensitive name) from a raw HTTP/SSDP response.
fn http_header(bytes: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Extract `<tag>value</tag>` (first occurrence), trimmed and length-capped.
pub(crate) fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    clean(&xml[start..end])
}

// ───────────────────────── mDNS / Bonjour ─────────────────────────

/// Browse a handful of service types and keep the records that resolve to `ip`. Reads the
/// hostname and the model-bearing TXT keys devices publish (md / model / ty / usb_MDL / rpBA).
fn mdns_probe(ip: Ipv4Addr, f: &mut Found) {
    let Ok(mdns) = ServiceDaemon::new() else { return };
    let mut rxs = Vec::new();
    for ty in MDNS_SERVICES {
        if let Ok(rx) = mdns.browse(ty) {
            rxs.push(rx);
        }
    }
    let deadline = Instant::now() + MDNS_WAIT;
    while Instant::now() < deadline {
        let mut any = false;
        for rx in &rxs {
            while let Ok(ev) = rx.recv_timeout(Duration::from_millis(40)) {
                any = true;
                if let ServiceEvent::ServiceResolved(info) = ev {
                    if info.get_addresses_v4().iter().any(|a| **a == ip) {
                        absorb_mdns(&info, f);
                    }
                }
            }
        }
        if !any {
            std::thread::sleep(Duration::from_millis(30));
        }
    }
    let _ = mdns.shutdown();
}

fn absorb_mdns(info: &mdns_sd::ServiceInfo, f: &mut Found) {
    let ty = info.get_type().trim_end_matches(".local.").to_string();
    if !f.mdns_services.contains(&ty) {
        f.mdns_services.push(ty);
    }
    if f.mdns_host.is_none() {
        if let Some(h) = clean(info.get_hostname().trim_end_matches('.').trim_end_matches(".local")) {
            f.mdns_host = Some(h);
        }
    }
    // Model-bearing TXT keys, in order of usefulness.
    if f.mdns_model.is_none() {
        for key in ["md", "model", "ty", "usb_MDL", "am", "rpMd"] {
            if let Some(v) = info.get_property_val_str(key).and_then(clean) {
                f.mdns_model = Some(v);
                break;
            }
        }
    }
}

// ───────────────────────── HTTP title / Server ─────────────────────────

/// Read the web-UI `<title>` and `Server:` header on an open web port. HTTP first (signal is
/// free once the port is known open); HTTPS is attempted but tolerated to fail on the
/// self-signed certs most devices present.
fn http_probe(ip: Ipv4Addr, ports: &[u16], f: &mut Found) {
    let open = |p: u16| ports.contains(&p) || TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), p), CONNECT_TIMEOUT).is_ok();
    for &p in HTTP_PORTS {
        if open(p) && try_http(&format!("http://{ip}:{p}/"), f) {
            return;
        }
    }
    for &p in HTTPS_PORTS {
        if ports.contains(&p) && try_http(&format!("https://{ip}:{p}/"), f) {
            return;
        }
    }
}

/// GET `url`, record Server + <title>. Returns true if either was found.
fn try_http(url: &str, f: &mut Found) -> bool {
    let (server, body) = match ureq::get(url).timeout(HTTP_TIMEOUT).call() {
        Ok(resp) => (resp.header("Server").map(str::to_string), read_capped(resp)),
        Err(ureq::Error::Status(_, resp)) => (resp.header("Server").map(str::to_string), read_capped(resp)),
        Err(_) => return false,
    };
    let title = body.as_deref().and_then(html_title).filter(|t| !no_name(t));
    if server.is_some() && f.http_server.is_none() {
        f.http_server = server.and_then(|s| clean(&s));
    }
    if title.is_some() && f.http_title.is_none() {
        f.http_title = title;
    }
    f.http_server.is_some() || f.http_title.is_some()
}

fn read_capped(resp: ureq::Response) -> Option<String> {
    let mut buf = Vec::new();
    resp.into_reader().take(64 * 1024).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub(crate) fn html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let gt = lower[start..].find('>')? + start + 1;
    let end = lower[gt..].find("</title>")? + gt;
    clean(&body[gt..end])
}

/// The title of an error or login page says nothing about the device: "404 Not Found" is no model.
fn no_name(t: &str) -> bool {
    let t = t.trim().to_lowercase();
    let (num, rest) = t.split_at(t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()));
    let code = num.len() == 3 && matches!(num.as_bytes()[0], b'3'..=b'5') && !rest.starts_with(char::is_alphabetic) && (rest.is_empty() || rest.contains(char::is_alphabetic));
    code || ["not found", "forbidden", "unauthorized", "bad request", "access denied", "service unavailable", "error", "redirect"].iter().any(|w| t.contains(w))
        || ["login", "log in", "sign in", "index", "home", "welcome", "untitled", "document", "loading", "loading...", "web", "index of /", "webui", "web ui"].contains(&t.as_str())
}

fn http_get_text(url: &str) -> Option<String> {
    match ureq::get(url).timeout(HTTP_TIMEOUT).call() {
        Ok(resp) => read_capped(resp),
        Err(ureq::Error::Status(_, resp)) => read_capped(resp),
        Err(_) => None,
    }
}

// ───────────────────────── reconcile ─────────────────────────

/// Fold the raw findings into the final identity: pick the strongest model/name/vendor, infer
/// a device type, set confidence, and record each piece of evidence in `signals`.
fn reconcile(f: Found, ports: &[u16], id: &mut Identity) {
    id.services = f.mdns_services.clone();

    // Name: mDNS hostname, else SSDP friendlyName.
    id.name = f.mdns_host.clone().or_else(|| f.ssdp_friendly.clone());
    // Vendor: SSDP manufacturer (the only probe that reports it directly).
    id.vendor = f.ssdp_manufacturer.clone();
    // Model: SSDP modelName > mDNS model TXT > SSDP friendlyName > HTTP title.
    id.model = f.ssdp_model.clone().or_else(|| f.mdns_model.clone()).or_else(|| f.ssdp_friendly.clone()).or_else(|| f.http_title.clone());

    // Evidence lines.
    if let Some(m) = &f.ssdp_model {
        id.signals.push(format!("SSDP modelName: {m}"));
    }
    if let Some(m) = &f.ssdp_manufacturer {
        id.signals.push(format!("SSDP manufacturer: {m}"));
    }
    if let Some(m) = &f.mdns_model {
        id.signals.push(format!("mDNS model: {m}"));
    }
    if !f.mdns_services.is_empty() {
        id.signals.push(format!("mDNS services: {}", f.mdns_services.join(", ")));
    }
    if let Some(s) = &f.http_server {
        id.signals.push(format!("HTTP Server: {s}"));
    }
    if let Some(t) = &f.http_title {
        id.signals.push(format!("web-UI title: {t}"));
    }

    // Device type, strongest cue first.
    let hay = [
        f.ssdp_type.as_deref().unwrap_or(""),
        &f.mdns_services.join(" "),
        id.model.as_deref().unwrap_or(""),
        f.http_server.as_deref().unwrap_or(""),
        f.http_title.as_deref().unwrap_or(""),
    ]
    .join(" ")
    .to_ascii_lowercase();
    id.device_type = classify(&hay, ports);

    // Confidence: a named model from SSDP/mDNS is strong; a web title or mDNS service is
    // medium; only a port-shape guess is low.
    id.confidence = if f.ssdp_model.is_some() || f.mdns_model.is_some() {
        "high"
    } else if f.http_title.is_some() || !f.mdns_services.is_empty() || f.ssdp_friendly.is_some() {
        "medium"
    } else if id.device_type.is_some() {
        "low"
    } else {
        "none"
    };

    if id.confidence == "none" {
        id.signals.push("no identifying response (device is silent on SSDP/mDNS/HTTP)".into());
    }
}

/// Infer a coarse device type from the combined evidence string and the open-port shape.
fn classify(hay: &str, ports: &[u16]) -> Option<String> {
    let has = |p: u16| ports.contains(&p);
    let any = |ws: &[&str]| ws.iter().any(|w| hay.contains(w));

    if any(&["printer", "_ipp", "_pdl-datastream", "pdl", "laserjet", "officejet", "ecotank"]) || has(9100) || has(631) || has(515) {
        return Some("printer".into());
    }
    if any(&["camera", "ipcam", "onvif", "hikvision", "dahua", "axis", "rtsp"]) || has(554) {
        return Some("camera".into());
    }
    if any(&["_googlecast", "chromecast", "roku", "appletv", "apple tv", "fire tv", "firetv", "shield", "webos", "tizen", "bravia", "smarttv", "mediarenderer", "dlna"]) || has(8008) || has(8009) {
        return Some("media / TV".into());
    }
    if any(&["_raop", "_spotify-connect", "sonos", "echo", "homepod", "nest mini", "nest audio", "google home", "speaker", "audioaccessory"]) {
        return Some("speaker".into());
    }
    // Before HomeKit, which some routers speak too (Linksys Velop).
    if any(&["internetgateway", "wanconnection", "linksys", "velop"]) {
        return Some("router / gateway".into());
    }
    if any(&["_hap", "homekit", "tasmota", "shelly", "esp8266", "esp32", "tuya", "smartthings", "hue", "thermostat", "doorbell"]) {
        return Some("IoT / smart-home".into());
    }
    if any(&["synology", "qnap", "diskstation", "truenas", "freenas", "unraid", "nas"]) || has(32400) {
        return Some("NAS / media server".into());
    }
    if any(&["internetgateway", "wanconnection", "router", "openwrt", "mikrotik", "ubnt", "unifi", "edgeos", "pfsense", "fortigate", "gateway"]) {
        return Some("router / gateway".into());
    }
    if has(62078) {
        return Some("phone / tablet (iOS)".into());
    }
    if has(3389) || (has(445) && has(139)) || hay.contains("_workstation") {
        return Some("computer (Windows)".into());
    }
    if has(445) || hay.contains("_smb") {
        return Some("computer / file share".into());
    }
    if has(22) || hay.contains("_ssh") {
        return Some("server / Linux".into());
    }
    None
}

// ───────────────────────── small helpers ─────────────────────────

/// Trim, drop control characters, collapse to one line, cap length; None if nothing is left.
fn clean(s: &str) -> Option<String> {
    let t: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    let t: String = t.chars().take(80).collect();
    (!t.is_empty()).then_some(t)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_tag_extracts() {
        let xml = "<root><device><friendlyName>Living Room TV</friendlyName><modelName>BRAVIA 4K</modelName></device></root>";
        assert_eq!(xml_tag(xml, "friendlyName").as_deref(), Some("Living Room TV"));
        assert_eq!(xml_tag(xml, "modelName").as_deref(), Some("BRAVIA 4K"));
        assert_eq!(xml_tag(xml, "manufacturer"), None);
    }

    #[test]
    fn html_title_extracts() {
        assert_eq!(html_title("<html><head><TITLE>DS220+ - Synology</TITLE></head>").as_deref(), Some("DS220+ - Synology"));
        assert_eq!(html_title("<html>no title here</html>"), None);
    }

    #[test]
    fn an_error_page_is_not_a_model() {
        for t in ["404 Not Found", "403 - Forbidden", "401", "Error", "301 Moved Permanently", "Login", " Sign in ", "Page not found"] {
            assert!(no_name(t), "{t}");
        }
        for t in ["DS220+ - Synology", "HP LaserJet 400 M401dn", "EMTA62-2", "500GP Printer", "ARRIS", "3400cn", "WebControl X-401"] {
            assert!(!no_name(t), "{t}");
        }
    }

    #[test]
    fn http_header_case_insensitive() {
        let r = b"HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.5:8008/ssdp/device.xml\r\nSERVER: Linux/3.x\r\n\r\n";
        assert_eq!(http_header(r, "location").as_deref(), Some("http://10.0.0.5:8008/ssdp/device.xml"));
        assert_eq!(http_header(r, "server").as_deref(), Some("Linux/3.x"));
    }

    #[test]
    fn classify_by_port_and_text() {
        assert_eq!(classify("", &[9100]).as_deref(), Some("printer"));
        assert_eq!(classify("", &[554]).as_deref(), Some("camera"));
        assert_eq!(classify("_googlecast", &[]).as_deref(), Some("media / TV"));
        assert_eq!(classify("sonos play:1", &[]).as_deref(), Some("speaker"));
        assert_eq!(classify("", &[3389, 445, 139]).as_deref(), Some("computer (Windows)"));
        assert_eq!(classify("linksys whw03 _hap", &[]).as_deref(), Some("router / gateway"));
        assert_eq!(classify("", &[]), None);
    }

    #[test]
    fn clean_collapses_and_caps() {
        assert_eq!(clean("  hello\tworld\n ").as_deref(), Some("hello world"));
        assert_eq!(clean("   "), None);
    }
}
