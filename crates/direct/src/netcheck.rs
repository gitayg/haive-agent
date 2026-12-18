// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The text of a device's `/net-check` answer (agent 3.41.0), shared by the `net_check` MCP tool
//! and `itai net`.

use serde_json::Value;

fn ms(v: &Value) -> String {
    v["ms"].as_u64().map_or(String::new(), |m| format!(" ({m} ms)"))
}

fn line(ok: bool, what: String, v: &Value) -> String {
    let mark = if ok { "ok  " } else { "FAIL" };
    match v["error"].as_str() {
        Some(e) if !ok => format!("  {mark} {what}: {e}{}", ms(v)),
        _ => format!("  {mark} {what}{}", ms(v)),
    }
}

/// `device` is the name to put in the heading.
pub fn net_text(device: &str, v: &Value) -> String {
    if v["ok"] != true {
        let e = v["error"].as_str().map_or_else(|| v.to_string(), str::to_string);
        return format!("[error] {e}");
    }
    let online = v["online"] == true;
    let mut out = vec![format!(
        "{device}: {} - {}",
        if online { "ONLINE" } else { "NOT ONLINE" },
        v["verdict"].as_str().unwrap_or("")
    )];
    if let Some(ip) = v["public_ip"].as_str() {
        let c = v["country"].as_str().map_or(String::new(), |c| format!(" ({c})"));
        out.push(format!("public IP: {ip}{c}"));
    }
    match v["gateway"].as_object() {
        Some(g) => {
            let ping = g.get("ping_ms").and_then(Value::as_u64).map_or("no ping reply (some routers never answer)".into(), |m| format!("answers ping in {m} ms"));
            let via = if v["default_route_via_vpn"] == true { ", through a VPN" } else { "" };
            out.push(format!(
                "gateway: {} on {}{via}, {ping}",
                g.get("ip").and_then(Value::as_str).unwrap_or("?"),
                g.get("iface").and_then(Value::as_str).unwrap_or("?")
            ));
        }
        None => out.push("gateway: none (no default route)".into()),
    }
    out.push("checks:".into());
    for t in v["tcp"].as_array().into_iter().flatten() {
        out.push(line(t["ok"] == true, format!("TCP {}", t["addr"].as_str().unwrap_or("")), t));
    }
    for d in v["dns"].as_array().into_iter().flatten() {
        let ok = d["ok"] == true;
        let to = d["addr"].as_str().map_or(String::new(), |a| format!(" -> {a}"));
        out.push(line(ok, format!("DNS {}{to}", d["name"].as_str().unwrap_or("")), d));
    }
    for h in v["https"].as_array().into_iter().flatten() {
        let st = h["status"].as_u64().map_or(String::new(), |s| format!(" -> HTTP {s}"));
        let loc = h["location"].as_str().map_or(String::new(), |l| format!(" (redirects to {l})"));
        out.push(line(h["ok"] == true, format!("HTTPS {}{st}{loc}", h["url"].as_str().unwrap_or("")), h));
    }
    let env: Vec<String> = v["proxy"]["env"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| format!("{}={}", e["var"].as_str().unwrap_or(""), e["value"].as_str().unwrap_or("")))
        .collect();
    let system = v["proxy"]["system"].as_str();
    out.push(match (env.is_empty(), system) {
        (true, None | Some("direct")) => "proxy: none".into(),
        _ => format!("proxy: {}", [system.map(|s| format!("system {s}")), (!env.is_empty()).then(|| env.join(", "))].into_iter().flatten().collect::<Vec<_>>().join("; ")),
    });
    let vpn: Vec<String> = v["vpn"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            let a: Vec<&str> = t["addrs"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            format!("{} {}", t["iface"].as_str().unwrap_or(""), a.join(" "))
        })
        .collect();
    out.push(if vpn.is_empty() { "VPN/tunnels: none up".into() } else { format!("VPN/tunnels: {}", vpn.join("; ")) });
    if let Some(m) = v["ms"].as_u64() {
        out.push(format!("(checked from the device in {m} ms)"));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_report_names_the_verdict_and_each_check() {
        let v = json!({"ok": true, "online": false, "verdict": "DNS is not working: x", "public_ip": null, "country": null,
            "gateway": {"ip": "192.168.1.1", "iface": "en0", "ping_ms": 3}, "default_route_via_vpn": false,
            "tcp": [{"addr": "1.1.1.1:443", "ok": true, "ms": 12}],
            "dns": [{"name": "github.com", "ok": false, "error": "timed out", "ms": 4000}],
            "https": [{"url": "https://www.gstatic.com/generate_204", "ok": false, "error": "dns failed", "ms": 5}],
            "proxy": {"env": [{"var": "HTTPS_PROXY", "value": "http://p:3128"}], "system": "direct"},
            "vpn": [{"iface": "utun6", "addrs": ["10.8.124.206/32"]}], "ms": 4012});
        let t = net_text("mac", &v);
        assert!(t.starts_with("mac: NOT ONLINE - DNS is not working"), "{t}");
        assert!(t.contains("gateway: 192.168.1.1 on en0, answers ping in 3 ms"), "{t}");
        assert!(t.contains("  ok   TCP 1.1.1.1:443 (12 ms)"), "{t}");
        assert!(t.contains("  FAIL DNS github.com: timed out (4000 ms)"), "{t}");
        assert!(t.contains("proxy: system direct; HTTPS_PROXY=http://p:3128"), "{t}");
        assert!(t.contains("VPN/tunnels: utun6 10.8.124.206/32"), "{t}");
        assert!(net_text("x", &json!({"ok": false, "error": "forbidden"})).contains("[error] forbidden"));
        let off = json!({"ok": true, "online": false, "verdict": "offline", "gateway": null, "proxy": {"env": [], "system": null}, "vpn": []});
        let t = net_text("x", &off);
        assert!(t.contains("gateway: none") && t.contains("proxy: none") && t.contains("VPN/tunnels: none up"), "{t}");
    }
}
