// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! `GET /net-check` (agent 3.41.0): is this machine on the internet, and if not, where does it stop?
//!
//! Every check runs from the device itself, in parallel, each with its own deadline, so the
//! answer comes back in about [`DEADLINE`] whatever is broken:
//! - the default route (gateway and interface) and whether the gateway answers a ping;
//! - TCP to two well-known IPs, which needs no DNS;
//! - DNS for two well-known names;
//! - HTTPS to a captive-portal probe (expects 204) and to Cloudflare's trace, which also
//!   says the public IP and country the internet sees;
//! - proxy settings (environment, and the system's on macOS and Windows), with any password removed;
//! - VPN or tunnel interfaces that are up, and whether the default route goes through one.
//!
//! The answer has a one-line `verdict` and the raw results. It only reads: nothing is changed.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{json_resp, Resp};

/// Each check's own limit. They run at once, so this is about the whole check's time too.
pub(crate) const DEADLINE: Duration = Duration::from_secs(4);
const TCP_TARGETS: [&str; 2] = ["1.1.1.1:443", "8.8.8.8:443"];
const DNS_NAMES: [&str; 2] = ["www.google.com", "github.com"];
/// Answers 204 with no body on an open internet; a captive portal or filtering proxy answers something else.
const PORTAL_PROBE: &str = "https://www.gstatic.com/generate_204";
const TRACE: &str = "https://www.cloudflare.com/cdn-cgi/trace";

pub(super) fn net_check_ep() -> Resp {
    json_resp(&run(), 200)
}

/// Runs `f` on its own thread and gives up on it after `limit`: a resolver or a command that
/// hangs cannot hold the answer back.
fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit).ok()
}

fn ms(t: Instant) -> u64 {
    t.elapsed().as_millis() as u64
}

pub(crate) fn run() -> Value {
    let started = Instant::now();
    let gw = std::thread::spawn(|| within(DEADLINE, gateway).flatten());
    let tcp: Vec<_> = TCP_TARGETS.iter().map(|a| std::thread::spawn(move || tcp_probe(a))).collect();
    let dns: Vec<_> = DNS_NAMES.iter().map(|n| std::thread::spawn(move || dns_probe(n))).collect();
    let portal = std::thread::spawn(|| https_probe(PORTAL_PROBE));
    let trace = std::thread::spawn(|| https_probe(TRACE));
    let proxy = std::thread::spawn(|| within(DEADLINE, proxy_settings).unwrap_or_else(|| json!({"env": [], "system": null})));
    let vpn = vpn_interfaces();

    let mut gateway = gw.join().ok().flatten();
    if let Some(g) = gateway.as_mut() {
        let ip = g["ip"].as_str().unwrap_or_default().to_string();
        g["ping_ms"] = within(DEADLINE, move || ping(&ip)).flatten().map_or(Value::Null, Value::from);
    }
    let tcp: Vec<Value> = tcp.into_iter().filter_map(|h| h.join().ok()).collect();
    let dns: Vec<Value> = dns.into_iter().filter_map(|h| h.join().ok()).collect();
    let portal = portal.join().unwrap_or(Value::Null);
    let trace = trace.join().unwrap_or(Value::Null);
    let proxy = proxy.join().unwrap_or(Value::Null);

    let (public_ip, country) = trace_fields(trace["body"].as_str().unwrap_or_default());
    let via_vpn = gateway
        .as_ref()
        .and_then(|g| g["iface"].as_str())
        .is_some_and(|i| vpn.iter().any(|v| v["iface"].as_str() == Some(i)));
    let facts = Facts {
        gateway: gateway.is_some(),
        tcp: tcp.iter().any(|t| t["ok"] == true),
        dns: dns.iter().any(|d| d["ok"] == true),
        portal_status: portal["status"].as_u64(),
        trace_ok: trace["status"].as_u64() == Some(200),
        proxy: proxy_configured(&proxy),
        tls_untrusted: [&portal, &trace].iter().any(|h| h["error"].as_str().is_some_and(untrusted_cert)),
    };
    let (online, verdict) = verdict(&facts);
    let mut trace = trace;
    if let Some(o) = trace.as_object_mut() {
        o.remove("body");
    }
    json!({
        "ok": true,
        "online": online,
        "verdict": verdict,
        "public_ip": public_ip,
        "country": country,
        "gateway": gateway,
        "default_route_via_vpn": via_vpn,
        "tcp": tcp,
        "dns": dns,
        "https": [portal, trace],
        "proxy": proxy,
        "vpn": vpn,
        "ms": ms(started),
    })
}

/// What the verdict is decided from.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Facts {
    pub gateway: bool,
    pub tcp: bool,
    pub dns: bool,
    /// The captive-portal probe's HTTP status, when it answered at all.
    pub portal_status: Option<u64>,
    pub trace_ok: bool,
    pub proxy: bool,
    /// An HTTPS check failed on a certificate this machine does not trust.
    pub tls_untrusted: bool,
}

/// A TLS error that means "a certificate from an issuer this machine does not trust".
pub(crate) fn untrusted_cert(e: &str) -> bool {
    let e = e.to_ascii_lowercase();
    e.contains("unknownissuer") || e.contains("unknown issuer") || e.contains("self signed") || e.contains("self-signed") || e.contains("invalid peer certificate")
}

pub(crate) fn verdict(f: &Facts) -> (bool, String) {
    let https = f.trace_ok || f.portal_status == Some(204);
    if https && f.portal_status.is_some_and(|s| s != 204) {
        return (true, "online, but something rewrites web traffic (captive portal or filtering proxy): the 204 probe was answered with something else".into());
    }
    if https {
        return (true, "online: DNS, TCP and HTTPS all work".into());
    }
    if f.portal_status.is_some() {
        return (false, "a captive portal or filtering proxy answers instead of the internet: sign in to the network or check the proxy".into());
    }
    if !f.gateway && !f.tcp && !f.dns {
        return (false, "offline: no default route, so the machine is not connected to any network".into());
    }
    if f.tcp && !f.dns {
        return (false, "DNS is not working: the internet answers by IP, but names do not resolve".into());
    }
    if f.dns && !f.tcp {
        let tail = if f.proxy { "; a proxy is configured, so direct connections may be blocked on purpose" } else { "" };
        return (false, format!("names resolve, but outbound connections are blocked (firewall, or a proxy is required){tail}"));
    }
    if f.tls_untrusted {
        return (false, "HTTPS is intercepted: web servers answer with certificates from an issuer this machine does not trust (TLS inspection by a proxy, firewall or security product); install its CA or exempt this machine".into());
    }
    if f.tcp && f.dns {
        let tail = if f.proxy { " (a proxy is configured: check it)" } else { "" };
        return (false, format!("TCP and DNS work, but HTTPS fails{tail}: TLS inspection or a filtering firewall"));
    }
    (false, "connected to the local network, but nothing beyond it answers: no internet".into())
}

fn tcp_probe(addr: &str) -> Value {
    let a: SocketAddr = addr.parse().expect("a literal address");
    let t = Instant::now();
    match TcpStream::connect_timeout(&a, DEADLINE) {
        Ok(_) => json!({"addr": addr, "ok": true, "ms": ms(t)}),
        Err(e) => json!({"addr": addr, "ok": false, "error": short_err(&e.to_string()), "ms": ms(t)}),
    }
}

fn dns_probe(name: &str) -> Value {
    let t = Instant::now();
    let host = format!("{name}:443");
    match within(DEADLINE, move || host.to_socket_addrs().map(|a| a.map(|s| s.ip().to_string()).collect::<Vec<_>>())) {
        Some(Ok(addrs)) if !addrs.is_empty() => json!({"name": name, "ok": true, "addr": addrs[0], "ms": ms(t)}),
        Some(Ok(_)) => json!({"name": name, "ok": false, "error": "no addresses", "ms": ms(t)}),
        Some(Err(e)) => json!({"name": name, "ok": false, "error": short_err(&e.to_string()), "ms": ms(t)}),
        None => json!({"name": name, "ok": false, "error": "timed out", "ms": ms(t)}),
    }
}

/// One HTTPS GET, no redirects followed, through the environment's proxy when one is set (as
/// other programs on the machine would go). `body` (at most 2 KiB) is kept for the trace and
/// removed before the answer is sent.
fn https_probe(url: &'static str) -> Value {
    let t = Instant::now();
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .try_proxy_from_env(true)
        .timeout_connect(DEADLINE)
        .timeout(DEADLINE)
        .build();
    let out = within(DEADLINE + Duration::from_millis(500), move || match agent.get(url).call() {
        Ok(r) => Ok(r),
        Err(ureq::Error::Status(_, r)) => Ok(r),
        Err(e) => Err(e.to_string().trim_start_matches(url).trim_start_matches(':').trim().to_string()),
    });
    match out {
        Some(Ok(r)) => {
            let status = r.status();
            let location = r.header("location").map(str::to_string);
            let mut body = String::new();
            use std::io::Read;
            let _ = r.into_reader().take(2048).read_to_string(&mut body);
            let mut v = json!({"url": url, "ok": status < 400, "status": status, "ms": ms(t), "body": body});
            if let Some(l) = location {
                v["location"] = l.into();
            }
            v
        }
        Some(Err(e)) => json!({"url": url, "ok": false, "error": short_err(&e), "ms": ms(t)}),
        None => json!({"url": url, "ok": false, "error": "timed out", "ms": ms(t)}),
    }
}

/// The `ip=` and `loc=` lines of Cloudflare's trace.
pub(crate) fn trace_fields(body: &str) -> (Value, Value) {
    let get = |k: &str| body.lines().find_map(|l| l.strip_prefix(k)).map(|v| Value::from(v.trim()));
    (get("ip=").unwrap_or(Value::Null), get("loc=").unwrap_or(Value::Null))
}

/// An error's first useful line, without the long chains some libraries print.
fn short_err(e: &str) -> String {
    let e = e.lines().next().unwrap_or(e);
    e.chars().take(200).collect()
}

fn quiet(cmd: &str, args: &[&str]) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args).stdin(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let o = c.output().ok()?;
    Some(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The default route: `{ip, iface}`.
fn gateway() -> Option<Value> {
    #[cfg(target_os = "linux")]
    {
        let (ip, iface) = linux_gateway(&std::fs::read_to_string("/proc/net/route").ok()?)?;
        Some(json!({"ip": ip, "iface": iface}))
    }
    #[cfg(target_os = "macos")]
    {
        let (ip, iface) = mac_gateway(&quiet("route", &["-n", "get", "default"])?)?;
        Some(json!({"ip": ip, "iface": iface}))
    }
    #[cfg(windows)]
    {
        let (ip, iface) = windows_gateway(&quiet("route", &["print", "-4", "0.0.0.0"])?)?;
        Some(json!({"ip": ip, "iface": iface}))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// `/proc/net/route`: the line whose destination is 00000000; the gateway is little-endian hex.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // parsed on its own platform; tested everywhere
pub(crate) fn linux_gateway(table: &str) -> Option<(String, String)> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 3 || f[1] != "00000000" {
            return None;
        }
        let g = u32::from_str_radix(f[2], 16).ok()?;
        Some((std::net::Ipv4Addr::from(g.to_le_bytes()).to_string(), f[0].to_string()))
    })
}

/// `route -n get default`: its `gateway:` and `interface:` lines.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // parsed on its own platform; tested everywhere
pub(crate) fn mac_gateway(out: &str) -> Option<(String, String)> {
    let get = |k: &str| out.lines().find_map(|l| l.trim().strip_prefix(k).map(|v| v.trim().to_string()));
    Some((get("gateway:")?, get("interface:").unwrap_or_default()))
}

/// `route print -4 0.0.0.0`: the first `0.0.0.0 0.0.0.0 <gateway> <interface address> <metric>` row
/// (the interface is given by its address on Windows).
#[cfg_attr(not(windows), allow(dead_code))] // parsed on its own platform; tested everywhere
pub(crate) fn windows_gateway(out: &str) -> Option<(String, String)> {
    out.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" && f[2].parse::<std::net::Ipv4Addr>().is_ok())
            .then(|| (f[2].to_string(), f[3].to_string()))
    })
}

/// One ping to the gateway, in milliseconds; None when it does not answer (some routers never do).
fn ping(ip: &str) -> Option<u64> {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let t = Instant::now();
    #[cfg(windows)]
    let out = quiet("ping", &["-n", "1", "-w", "1500", ip])?;
    #[cfg(target_os = "macos")]
    let out = quiet("ping", &["-c", "1", "-t", "2", ip])?;
    #[cfg(not(any(windows, target_os = "macos")))]
    let out = quiet("ping", &["-c", "1", "-W", "2", ip])?;
    let low = out.to_ascii_lowercase();
    (low.contains("ttl=") || low.contains("ttl ")).then(|| ms(t))
}

/// Proxy settings: environment variables (password removed) and the system's own.
fn proxy_settings() -> Value {
    let env: Vec<Value> = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .filter_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()).map(|v| json!({"var": k, "value": strip_userinfo(&v)})))
        .collect();
    #[cfg(target_os = "macos")]
    let system = quiet("scutil", &["--proxy"]).map(|o| mac_proxy(&o)).unwrap_or(Value::Null);
    #[cfg(windows)]
    let system = quiet("netsh", &["winhttp", "show", "proxy"]).map(|o| windows_proxy(&o)).unwrap_or(Value::Null);
    #[cfg(not(any(target_os = "macos", windows)))]
    let system = Value::Null;
    json!({"env": env, "system": system})
}

fn proxy_configured(p: &Value) -> bool {
    p["env"].as_array().is_some_and(|a| !a.is_empty()) || p["system"].as_str().is_some_and(|s| s != "direct")
}

/// `scheme://user:pass@host:port` → `scheme://host:port`.
pub(crate) fn strip_userinfo(v: &str) -> String {
    let (scheme, rest) = v.split_once("://").map_or(("", v), |(s, r)| (s, r));
    let rest = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    if scheme.is_empty() { rest.to_string() } else { format!("{scheme}://{rest}") }
}

/// `scutil --proxy`: the HTTPS proxy, else the auto-config URL, else "direct".
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // parsed on its own platform; tested everywhere
pub(crate) fn mac_proxy(out: &str) -> Value {
    let get = |k: &str| {
        out.lines().find_map(|l| {
            let (a, b) = l.split_once(':')?;
            (a.trim() == k).then(|| b.trim().to_string())
        })
    };
    if get("HTTPSEnable").as_deref() == Some("1") {
        if let Some(h) = get("HTTPSProxy") {
            return format!("{h}:{}", get("HTTPSPort").unwrap_or_default()).into();
        }
    }
    if get("ProxyAutoConfigEnable").as_deref() == Some("1") {
        return format!("auto-config {}", get("ProxyAutoConfigURLString").unwrap_or_default()).into();
    }
    "direct".into()
}

/// `netsh winhttp show proxy`: "direct", or the proxy server line.
#[cfg_attr(not(windows), allow(dead_code))] // parsed on its own platform; tested everywhere
pub(crate) fn windows_proxy(out: &str) -> Value {
    if out.to_ascii_lowercase().contains("direct access") {
        return "direct".into();
    }
    out.lines()
        .find_map(|l| l.trim().strip_prefix("Proxy Server(s)").map(|v| v.trim_start_matches([' ', ':']).trim().to_string()))
        .map_or(Value::Null, Value::from)
}

/// Interface names that VPN and tunnel software uses.
pub(crate) fn vpn_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["utun", "tun", "tap", "wg", "ppp", "ipsec", "zt", "tailscale", "nordlynx", "gpd", "cscotun", "wireguard", "openvpn", "zerotier", "globalprotect", "pangp", "fortinet", "anyconnect", "wintun", "vpn"]
        .iter()
        .any(|p| n.starts_with(p) || (p.len() > 4 && n.contains(p)))
}

/// Up VPN or tunnel interfaces with a routable address (link-local ones carry no traffic).
fn vpn_interfaces() -> Vec<Value> {
    let nets = sysinfo::Networks::new_with_refreshed_list();
    let mut out: Vec<Value> = nets
        .iter()
        .filter(|(name, _)| vpn_name(name))
        .filter_map(|(name, d)| {
            let addrs: Vec<String> = d
                .ip_networks()
                .iter()
                .filter(|n| match n.addr {
                    std::net::IpAddr::V4(a) => !a.is_link_local() && !a.is_loopback(),
                    std::net::IpAddr::V6(a) => (a.segments()[0] & 0xe000) == 0x2000,
                })
                .map(|n| format!("{}/{}", n.addr, n.prefix))
                .collect();
            (!addrs.is_empty()).then(|| json!({"iface": name, "addrs": addrs}))
        })
        .collect();
    out.sort_by(|a, b| a["iface"].as_str().cmp(&b["iface"].as_str()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gateway_is_read_from_each_platforms_route_table() {
        let linux = "Iface\tDestination\tGateway \tFlags\nwlp6s0\t0000A8C0\t00000000\t0001\nwlp6s0\t00000000\t01FFA8C0\t0003\n";
        assert_eq!(linux_gateway(linux), Some(("192.168.255.1".into(), "wlp6s0".into())));
        assert_eq!(linux_gateway("Iface\tDestination\tGateway\n"), None);
        let mac = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n";
        assert_eq!(mac_gateway(mac), Some(("192.168.1.1".into(), "en0".into())));
        let win = "IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     25\n";
        assert_eq!(windows_gateway(win), Some(("192.168.1.1".into(), "192.168.1.50".into())));
        assert_eq!(windows_gateway("Active Routes:\nNone\n"), None);
    }

    #[test]
    fn proxies_are_read_without_their_password() {
        assert_eq!(strip_userinfo("http://bob:secret@proxy.corp:3128"), "http://proxy.corp:3128");
        assert_eq!(strip_userinfo("proxy.corp:3128"), "proxy.corp:3128");
        let mac = "<dictionary> {\n  HTTPSEnable : 1\n  HTTPSPort : 8080\n  HTTPSProxy : 10.0.0.5\n}\n";
        assert_eq!(mac_proxy(mac), "10.0.0.5:8080");
        assert_eq!(mac_proxy("<dictionary> {\n  HTTPEnable : 0\n}\n"), "direct");
        let pac = "<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://wpad/wpad.dat\n}\n";
        assert_eq!(mac_proxy(pac), "auto-config http://wpad/wpad.dat");
        assert_eq!(windows_proxy("Current WinHTTP proxy settings:\n\n    Direct access (no proxy server).\n"), "direct");
        assert_eq!(windows_proxy("Current WinHTTP proxy settings:\n\n    Proxy Server(s) :  10.1.1.1:8080\n    Bypass List     :  (none)\n"), "10.1.1.1:8080");
    }

    #[test]
    fn tunnel_interfaces_are_recognised_and_ordinary_ones_are_not() {
        for n in ["utun6", "tun0", "wg0", "ppp0", "tailscale0", "NordLynx", "Wintun Userspace Tunnel", "PANGP Virtual Ethernet Adapter"] {
            assert!(vpn_name(n), "{n}");
        }
        for n in ["en0", "eth0", "wlp6s0", "Wi-Fi", "Ethernet 2", "docker0", "lo", "awdl0", "virbr0"] {
            assert!(!vpn_name(n), "{n}");
        }
    }

    #[test]
    fn the_trace_gives_the_public_ip_and_country() {
        let (ip, loc) = trace_fields("fl=1\nh=www.cloudflare.com\nip=47.206.81.185\nts=1\nloc=US\n");
        assert_eq!((ip, loc), (json!("47.206.81.185"), json!("US")));
        assert_eq!(trace_fields(""), (Value::Null, Value::Null));
    }

    #[test]
    fn the_verdict_names_where_it_stops() {
        let all = Facts { gateway: true, tcp: true, dns: true, portal_status: Some(204), trace_ok: true, proxy: false, tls_untrusted: false };
        let v = |f: Facts| verdict(&f);
        assert_eq!(v(all).0, true);
        assert!(v(all).1.starts_with("online: DNS"));
        assert!(v(Facts { portal_status: Some(302), trace_ok: false, ..all }).1.contains("captive portal"));
        assert!(!v(Facts { portal_status: Some(302), trace_ok: false, ..all }).0);
        assert!(v(Facts { portal_status: Some(200), ..all }).1.contains("rewrites"));
        let none = Facts::default();
        assert!(v(none).1.contains("no default route"));
        assert!(v(Facts { gateway: true, ..none }).1.contains("local network"));
        assert!(v(Facts { gateway: true, tcp: true, ..none }).1.contains("DNS is not working"));
        assert!(v(Facts { gateway: true, dns: true, proxy: true, ..none }).1.contains("proxy is configured"));
        assert!(v(Facts { gateway: true, dns: true, tcp: true, ..none }).1.contains("HTTPS fails"));
        assert!(v(Facts { gateway: true, dns: true, tcp: true, tls_untrusted: true, ..none }).1.contains("intercepted"));
        assert!(untrusted_cert("Connection Failed: tls connection init failed: invalid peer certificate: UnknownIssuer"));
        assert!(!untrusted_cert("Connection Failed: Connect error: connection refused"));
    }
}
