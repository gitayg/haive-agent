// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What devices say over HTTP: ONVIF, the makers' own information pages, and IPP for printers.

use crate::doing::step;
use std::io::Read;
use std::net::Ipv4Addr;
use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine;

use super::{Found, Logins};
use crate::identify::html_title;

const TIMEOUT: Duration = Duration::from_millis(2500);

fn client() -> &'static ureq::Agent {
    static C: OnceLock<ureq::Agent> = OnceLock::new();
    C.get_or_init(|| {
        // No redirects: they could lead off the device. No proxy: it is on this network.
        ureq::AgentBuilder::new().redirects(0).try_proxy_from_env(false).timeout(TIMEOUT).tls_config(it_ai_crypto::tls::unverified_client()).build()
    })
}

struct Page {
    status: u16,
    body: Vec<u8>,
    location: String,
    challenges: Vec<String>,
}

impl Page {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn send(base: &str, path: &str, body: Option<(&str, &[u8])>, auth: Option<&str>) -> Option<Page> {
    let mut r = client().request(if body.is_some() { "POST" } else { "GET" }, &format!("{base}{path}"));
    if let Some(a) = auth {
        r = r.set("Authorization", a);
    }
    let r = match body {
        Some((ty, b)) => r.set("Content-Type", ty).send_bytes(b),
        None => r.call(),
    };
    let r = match r {
        Ok(r) | Err(ureq::Error::Status(_, r)) => r,
        Err(_) => return None,
    };
    let (status, location) = (r.status(), r.header("Location").unwrap_or("").to_string());
    let challenges = r.all("WWW-Authenticate").into_iter().map(String::from).collect();
    let mut b = vec![];
    let _ = r.into_reader().take(256 * 1024).read_to_end(&mut b);
    Some(Page { status, body: b, location, challenges })
}

/// The same request again with the first login the device takes; each is tried once.
fn send_as(base: &str, path: &str, body: Option<(&str, &[u8])>, l: &Logins) -> Option<Page> {
    let mut p = send(base, path, body, None)?;
    for (user, pass) in &l.web {
        if p.status != 401 {
            break;
        }
        let a = digest(&p.challenges, if body.is_some() { "POST" } else { "GET" }, path, user, pass, &nonce())?;
        p = send(base, path, body, Some(&a))?;
    }
    Some(p)
}

fn nonce() -> String {
    it_ai_crypto::random_bytes::<8>().map(|b| it_ai_crypto::hex(&b)).unwrap_or_default()
}

/// RFC 7616: SHA-256 where the device offers it, else MD5 (not in a FIPS build). `Basic` is
/// never answered: it would hand the password over readable.
fn digest(challenges: &[String], method: &str, uri: &str, user: &str, pass: &str, cnonce: &str) -> Option<String> {
    let parse = |c: &String| -> Option<Vec<(String, String)>> {
        let c = c.trim();
        let rest = c.get(..7).filter(|p| p.eq_ignore_ascii_case("digest ")).map(|_| &c[7..])?;
        let (mut out, mut cur, mut q) = (vec![], String::new(), false);
        for ch in rest.chars().chain([',']) {
            match ch {
                '"' => q = !q,
                ',' if !q => {
                    if let Some((k, v)) = cur.split_once('=') {
                        out.push((k.trim().to_lowercase(), v.trim().to_string()));
                    }
                    cur.clear();
                }
                c => cur.push(c),
            }
        }
        Some(out)
    };
    let all: Vec<_> = challenges.iter().filter_map(parse).collect();
    fn get<'a>(c: &'a [(String, String)], k: &str) -> &'a str {
        c.iter().find(|x| x.0 == k).map_or("", |x| x.1.as_str())
    }
    let sha = all.iter().find(|c| get(c, "algorithm").eq_ignore_ascii_case("SHA-256"));
    let (c, h): (_, fn(&str) -> String) = match sha {
        Some(c) => (c, |s| it_ai_crypto::sha256_hex(s.as_bytes())),
        #[cfg(not(feature = "fips"))]
        None => (all.iter().find(|c| matches!(get(c, "algorithm").to_uppercase().as_str(), "" | "MD5"))?, |s| it_ai_crypto::hex(&it_ai_crypto::legacy::md5(s.as_bytes()))),
        #[cfg(feature = "fips")]
        None => return None,
    };
    let (realm, nonce, opaque) = (get(c, "realm"), get(c, "nonce"), get(c, "opaque"));
    let qop = get(c, "qop").split(',').any(|q| q.trim() == "auth");
    let (a1, a2) = (h(&format!("{user}:{realm}:{pass}")), h(&format!("{method}:{uri}")));
    let r = if qop { h(&format!("{a1}:{nonce}:00000001:{cnonce}:auth:{a2}")) } else { h(&format!("{a1}:{nonce}:{a2}")) };
    let mut o = format!("Digest username=\"{}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{r}\"", user.replace(['"', '\\', '\r', '\n'], ""));
    if sha.is_some() {
        o += ", algorithm=SHA-256";
    }
    if qop {
        o += &format!(", qop=auth, nc=00000001, cnonce=\"{cnonce}\"");
    }
    if !opaque.is_empty() {
        o += &format!(", opaque=\"{opaque}\"");
    }
    Some(o)
}

/// The text of the first `<tag>` or `<any:tag>`, attributes or not.
fn xml(doc: &str, tag: &str) -> String {
    for (i, _) in doc.match_indices('<') {
        let r = &doc[i + 1..];
        let Some(end) = r.find('>') else { break };
        let name = r[..end].split_whitespace().next().unwrap_or("");
        if name.rsplit(':').next() == Some(tag) && !r[..end].ends_with('/') {
            let body = &r[end + 1..];
            return body[..body.find('<').unwrap_or(0)].trim().replace("&amp;", "&");
        }
    }
    String::new()
}

pub fn probe(ip: Ipv4Addr, open: &[u16], ot: bool, l: &Logins, maker: &str, f: &mut Found) {
    let base = |p: u16| format!("{}://{ip}:{p}", if matches!(p, 443 | 8443) { "https" } else { "http" });
    let ports: Vec<u16> = open.iter().copied().filter(|p| matches!(p, 80 | 443 | 5000 | 8000 | 8080 | 8443)).collect();
    step("reading its web page");
    // Port 80 first: HTTPS on old devices is often too old to talk to.
    let Some(first) = ports.iter().find_map(|p| send(&base(*p), "/", None, None).map(|r| (*p, r))) else { return };
    let (port, page) = first;
    let b = base(port);
    let body = page.text();
    let title = html_title(&body).unwrap_or_default();
    let t = format!("{} {} {} {title} {}", f.maker, f.os, f.model, body.chars().take(20_000).collect::<String>()).to_lowercase();
    let is = |w: &[&str]| w.iter().any(|w| t.contains(w));
    if !matches!(port, 443 | 8443) && !page.location.starts_with("https:") && (page.status == 200 || page.status == 401) && (body.to_lowercase().contains("password") || page.status == 401) {
        f.weak("http-login", "medium", format!("Its login page (port {port}) works without encryption, so passwords cross the network readable. Turn on HTTPS only."));
    }
    if f.complete() || ot {
        return;
    }
    let camera = open.contains(&554);
    if ["linksys", "belkin"].iter().any(|m| maker.to_lowercase().contains(m)) || is(&["linksys", "/jnap"]) {
        step("asking its model and firmware the Linksys way");
        linksys(&b, f);
    }
    if camera || is(&["axis"]) {
        step("asking its model and firmware as an Axis camera");
        axis(&b, f);
    }
    if !f.complete() && (camera || is(&["hikvision", "/doc/page/login.asp", "webcomponents"])) {
        step("asking its model and firmware as a Hikvision camera");
        hikvision(&b, l, f);
    }
    if !f.complete() && camera {
        for p in ports.iter().filter(|p| !matches!(p, 443 | 8443)) {
            step("asking its model and firmware as a camera (ONVIF)");
            onvif(&base(*p), l, f);
            if f.complete() {
                break;
            }
        }
    }
    if !f.complete() && is(&["synology", "diskstation"]) {
        // <modelNumber>DS920+ 7.2-64570</modelNumber>
        let s = if open.contains(&5000) { base(5000) } else { b.clone() };
        if let Some(p) = send(&s, "/ssdp/desc-DSM-eth0.xml", None, None) {
            let m = xml(&p.text(), "modelNumber");
            if let Some((m, v)) = m.split_once(' ') {
                f.add("web", "Synology", m, v);
            }
        }
    }
    if !f.complete() && is(&["routeros", "mikrotik"]) {
        // <h1>RouterOS v6.48.6</h1>
        f.add("web", "MikroTik", "", super::after(&body, "RouterOS v").map(|v| v.split('<').next().unwrap_or(v)).unwrap_or(""));
    }
    if !f.complete() && is(&["laserjet", "officejet", "pagewide", "hp-chai", "hp color", "designjet", "deskjet"]) {
        if let Some(p) = send(&b, "/DevMgmt/ProductConfigDyn.xml", None, None).filter(|p| p.status == 200) {
            let t = p.text();
            f.add("web", "HP", &xml(&t, "MakeAndModel"), &xml(&t, "Revision"));
        }
    }
}

/// What Linksys's own app asks a router first (JNAP); it answers without a login. Only this
/// action, which reads.
fn linksys(base: &str, f: &mut Found) {
    let r = client().post(&format!("{base}/JNAP/")).set("Content-Type", "application/json; charset=UTF-8").set("X-JNAP-Action", "http://linksys.com/jnap/core/GetDeviceInfo").send_bytes(b"{}");
    let Ok(r) = r else { return };
    let mut b = vec![];
    let _ = r.into_reader().take(256 * 1024).read_to_end(&mut b);
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
    if v["result"] == "OK" {
        let of = |k: &str| v["output"][k].as_str().unwrap_or("");
        f.add("jnap", Some(of("manufacturer")).filter(|m| !m.is_empty()).unwrap_or("Linksys"), of("modelNumber"), of("firmwareVersion"));
    }
}

/// AXIS OS answers this without a login.
fn axis(base: &str, f: &mut Found) {
    let q = br#"{"apiVersion":"1.0","method":"getAllUnrestrictedProperties"}"#;
    let Some(p) = send(base, "/axis-cgi/basicdeviceinfo.cgi", Some(("application/json", q)), None) else { return };
    let v: serde_json::Value = serde_json::from_slice(&p.body).unwrap_or_default();
    let v = &v["data"]["propertyList"];
    let s = |k: &str| v[k].as_str().unwrap_or("");
    if !s("ProdNbr").is_empty() {
        f.add("web", "Axis", &format!("AXIS {}", s("ProdNbr")), s("Version"));
    }
}

fn hikvision(base: &str, l: &Logins, f: &mut Found) {
    let Some(p) = send_as(base, "/ISAPI/System/deviceInfo", None, l).filter(|p| p.status == 200) else { return };
    let t = p.text();
    if !xml(&t, "firmwareVersion").is_empty() {
        f.add("web", "Hikvision", &xml(&t, "model"), &format!("{} {}", xml(&t, "firmwareVersion"), xml(&t, "firmwareReleasedDate")));
    }
}

fn soap(header: &str, body: &str) -> String {
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"#)
}

/// ONVIF GetDeviceInformation: without a login where the camera allows it, else with the
/// admin's, as HTTP digest or as a WS-UsernameToken digest.
fn onvif(base: &str, l: &Logins, f: &mut Found) {
    const PATH: &str = "/onvif/device_service";
    const TYPE: &str = "application/soap+xml; charset=utf-8";
    let info = r#"<GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>"#;
    let ask = |header: &str, l: &Logins| send_as(base, PATH, Some((TYPE, soap(header, info).as_bytes())), l);
    let Some(mut p) = ask("", l) else { return };
    if xml(&p.text(), "FirmwareVersion").is_empty() {
        #[cfg(not(feature = "fips"))]
        for (user, pass) in &l.web {
            // The digest covers the camera's own time.
            let q = r#"<GetSystemDateAndTime xmlns="http://www.onvif.org/ver10/device/wsdl"/>"#;
            let clock = send(base, PATH, Some((TYPE, soap("", q).as_bytes())), None).and_then(|p| clock(&p.text())).unwrap_or_default();
            let Some(r) = ask(&token(user, pass, &clock, &it_ai_crypto::random_bytes::<16>().unwrap_or_default()), &Logins::default()) else { return };
            p = r;
            if !xml(&p.text(), "FirmwareVersion").is_empty() {
                break;
            }
        }
    }
    let t = p.text();
    f.add("onvif", &xml(&t, "Manufacturer"), &xml(&t, "Model"), &xml(&t, "FirmwareVersion"));
}

#[cfg(not(feature = "fips"))]
fn clock(t: &str) -> Option<String> {
    let t = &t[t.find("UTCDateTime")?..];
    let n = |k: &str| xml(t, k).parse::<u32>().ok();
    Some(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", n("Year")?, n("Month")?, n("Day")?, n("Hour")?, n("Minute")?, n("Second")?))
}

#[cfg(not(feature = "fips"))]
fn token(user: &str, pass: &str, created: &str, nonce: &[u8; 16]) -> String {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let d = b64(&it_ai_crypto::legacy::sha1(&[&nonce[..], created.as_bytes(), pass.as_bytes()].concat()));
    let user = user.replace('&', "&amp;").replace('<', "&lt;");
    format!(
        r#"<Security xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><UsernameToken><Username>{user}</Username><Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{d}</Password><Nonce>{}</Nonce><Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">{created}</Created></UsernameToken></Security>"#,
        b64(nonce)
    )
}

/// IPP Get-Printer-Attributes: what every network printer of the last twenty years answers.
pub fn ipp(ip: Ipv4Addr, port: u16, f: &mut Found) {
    let mut q = vec![1, 1, 0, 0x0b, 0, 0, 0, 1, 1];
    let uri = format!("ipp://{ip}:{port}/ipp/print");
    let attrs = ["printer-make-and-model", "printer-firmware-string-version", "printer-firmware-version"];
    let mut add = |tag: u8, name: &str, v: &str| {
        q.push(tag);
        q.extend((name.len() as u16).to_be_bytes());
        q.extend(name.as_bytes());
        q.extend((v.len() as u16).to_be_bytes());
        q.extend(v.as_bytes());
    };
    add(0x47, "attributes-charset", "utf-8");
    add(0x48, "attributes-natural-language", "en");
    add(0x45, "printer-uri", &uri);
    for (i, a) in attrs.iter().enumerate() {
        add(0x44, if i == 0 { "requested-attributes" } else { "" }, a);
    }
    q.push(3);
    let Some(p) = send(&format!("http://{ip}:{port}"), "/ipp/print", Some(("application/ipp", &q)), None) else { return };
    let a = ipp_attributes(&p.body);
    let get = |k: &str| a.iter().find(|x| x.0 == k).map_or("", |x| x.1.as_str());
    let model = get(attrs[0]);
    let maker = if model.to_lowercase().starts_with("hp ") { "HP" } else { model.split(' ').next().unwrap_or("") };
    f.add("ipp", maker, model, if get(attrs[1]).is_empty() { get(attrs[2]) } else { get(attrs[1]) });
}

fn ipp_attributes(b: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![];
    let mut at = 8;
    while let Some(&tag) = b.get(at) {
        at += 1;
        if tag == 3 {
            break;
        }
        if tag < 0x10 {
            continue;
        }
        let mut take = || {
            let n = u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]) as usize;
            let v = b.get(at + 2..at + 2 + n)?;
            at += 2 + n;
            Some(String::from_utf8_lossy(v).into_owned())
        };
        let (Some(n), Some(v)) = (take(), take()) else { break };
        if !n.is_empty() {
            out.push((n, v));
        }
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn digest_as_in_the_rfc() {
        // RFC 7616 section 3.9.1.
        let c = |a: &str| format!(r#"Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm={a}, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#);
        let ask = |cs: &[String]| digest(cs, "GET", "/dir/index.html", "Mufasa", "Circle of Life", "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ");
        let r = ask(&[c("MD5"), c("SHA-256")]).unwrap();
        assert!(r.contains("753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1") && r.contains("algorithm=SHA-256"), "{r}");
        let r = ask(&[c("MD5")]);
        assert_eq!(r.is_some_and(|r| r.contains("8ca523f5e9506fed4657c9700eebdbec")), !it_ai_crypto::FIPS);
        // A readable password is never sent.
        assert_eq!(ask(&["Basic realm=\"x\"".into()]), None);
    }

    #[test]
    fn xml_with_any_prefix() {
        let t = r#"<s:Body><tds:GetDeviceInformationResponse><tds:Manufacturer>HIKVISION</tds:Manufacturer><tds:Model a="b">DS-2CD2143G0-I</tds:Model><tds:Empty/></tds:GetDeviceInformationResponse>"#;
        assert_eq!((xml(t, "Manufacturer").as_str(), xml(t, "Model").as_str(), xml(t, "Empty").as_str(), xml("<a", "a").as_str()), ("HIKVISION", "DS-2CD2143G0-I", "", ""));
    }

    pub fn ipp_answer() -> Vec<u8> {
        let mut b = vec![1, 1, 0, 0, 0, 0, 0, 1, 4];
        for (n, v) in [("printer-make-and-model", "HP LaserJet Pro M404dn"), ("printer-firmware-string-version", "002_2306A")] {
            b.push(0x41);
            for s in [n, v] {
                b.extend((s.len() as u16).to_be_bytes());
                b.extend(s.as_bytes());
            }
        }
        b.push(3);
        b
    }

    #[test]
    fn ipp_answers_whole_and_cut() {
        assert_eq!(ipp_attributes(&ipp_answer())[1], ("printer-firmware-string-version".into(), "002_2306A".into()));
        for n in 0..ipp_answer().len() {
            ipp_attributes(&ipp_answer()[..n]);
        }
    }

    #[test]
    fn the_username_token_of_the_onvif_guide() {
        // ONVIF Application Programmer's Guide, 6.1.1.3.
        #[cfg(not(feature = "fips"))]
        {
            let n: [u8; 16] = base64::engine::general_purpose::STANDARD.decode("LKqI6G/AikKCQrN0zqZFlg==").unwrap().try_into().unwrap();
            assert!(token("user", "userpassword", "2010-09-16T07:50:45Z", &n).contains("tuOSpGlFlIXsozq4HFNeeGeFLEI="));
        }
    }

    pub fn try_onvif(base: &str, l: &Logins, f: &mut Found) {
        onvif(base, l, f)
    }
    pub fn try_hikvision(base: &str, l: &Logins, f: &mut Found) {
        hikvision(base, l, f)
    }
    pub fn try_linksys(base: &str, f: &mut Found) {
        linksys(base, f)
    }
    pub fn try_axis(base: &str, f: &mut Found) {
        axis(base, f)
    }
}
