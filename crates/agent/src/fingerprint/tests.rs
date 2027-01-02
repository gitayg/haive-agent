use std::net::TcpListener;

use super::*;
use crate::snmp::{tests::fake, SYS_DESCR, SYS_OBJECT};

const ME: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// A TCP device: each connection gets `answers` in turn, one per request.
fn device(answers: Vec<Vec<u8>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let (mut s, answers) = (s.unwrap(), answers.clone());
            std::thread::spawn(move || {
                let mut b = [0; 4096];
                for a in answers {
                    if s.read(&mut b).unwrap_or(0) == 0 || s.write_all(&a).is_err() {
                        return;
                    }
                }
                let _ = s.read(&mut b);
            });
        }
    });
    port
}

/// A web device: `reply(request text)` → (status, extra header, body).
fn web(reply: fn(&str) -> (u16, &'static str, String)) -> String {
    let s = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", s.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        for mut r in s.incoming_requests() {
            let mut b = String::new();
            let _ = r.as_reader().read_to_string(&mut b);
            let auth = r.headers().iter().find(|h| h.field.equiv("Authorization")).map_or("", |h| h.value.as_str()).to_string();
            let (code, header, body) = reply(&format!("{} {}\n{auth}\n{b}", r.method(), r.url()));
            let mut resp = tiny_http::Response::from_string(body).with_status_code(code);
            if let Some((k, v)) = header.split_once(": ") {
                resp.add_header(tiny_http::Header::from_bytes(k, v).unwrap());
            }
            let _ = r.respond(resp);
        }
    });
    base
}

fn snmp_of(descr: &'static str, object: &'static str, more: Vec<(Vec<u32>, &'static str)>, community: &'static str) -> Found {
    let mut mib = vec![(SYS_DESCR.to_vec(), descr)];
    mib.push((SYS_OBJECT.to_vec(), object));
    mib.extend(more);
    let port = fake(community, mib);
    let mut f = Found::default();
    snmp(ME, port, &Logins { communities: vec!["ro".into()], ..Default::default() }, &mut f);
    f
}

#[test]
fn ot_devices_over_their_own_protocols() {
    let mut f = Found::default();
    let mut cc = vec![0; 22];
    cc[5] = 0xd0;
    let mut ack = vec![0; 27];
    ack[7] = 0x32;
    ot::s7(ME, device(vec![cc, ack, ot::tests::s7_answer()]), &mut f);
    assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str()), ("Siemens", "6ES7 511-1AK02-0AB0", "V2.8.1"));

    let mut f = Found::default();
    ot::modbus(ME, device(vec![ot::tests::modbus_answer()]), &mut f);
    assert_eq!((f.model.as_str(), f.firmware.as_str()), ("BMX P34 2020", "v2.9"));

    let mut f = Found::default();
    ot::enip(ME, device(vec![ot::tests::enip_answer()]), &mut f);
    assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str()), ("Rockwell Automation", "1756-L83E/B", "33.011"));
}

#[test]
fn snmp_reads_the_entity_table_and_reports_the_default_community() {
    let col = |c: u32, i: u32| [&ENTITY[..], &[c, i]].concat();
    let more = || vec![(col(10, 1), "1.2.3"), (col(12, 1), "Acme"), (col(13, 1), "X-100")];
    let f = snmp_of("Acme switch", "oid:1.3.6.1.4.1.99999.1", more(), "public");
    assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str(), f.weak[0].0), ("Acme", "X-100", "1.2.3", "snmp-public"));
    // Its own community: read just the same, nothing to report.
    let f = snmp_of("Acme switch", "oid:1.3.6.1.4.1.99999.1", more(), "ro");
    assert_eq!((f.model.as_str(), f.weak.len()), ("X-100", 0));
    let f = snmp_of("Linux nas 4.4", "oid:1.3.6.1.4.1.8072.3.2.10", vec![(vec![1, 3, 6, 1, 4, 1, 6574, 1, 5, 1, 0], "DS920+"), (vec![1, 3, 6, 1, 4, 1, 6574, 1, 5, 3, 0], "DSM 7.2-64570")], "ro");
    assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str()), ("Synology", "DS920+", "7.2-64570"));
}

#[test]
fn snmp_as_each_maker_writes_it() {
    let model = |m: &'static str| (([&ENTITY[..], &[13, 1]].concat()), m);
    for (descr, object, more, want) in [
        ("Cisco IOS XE Software, Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc3)", "oid:1.3.6.1.4.1.9.1.2494", vec![model("C9300-24P")], ("Cisco", "C9300-24P", "17.3.4")),
        ("", "oid:1.3.6.1.4.1.12356.101.1.643", vec![(vec![1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, 1, 0], "v7.2.4,build1396,230131 (GA.F)"), model("FGT_60F")], ("Fortinet", "FGT_60F", "v7.2.4,build1396,230131 (GA.F)")),
        ("RouterOS RB4011iGS+", "oid:1.3.6.1.4.1.14988.1", vec![(vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 4, 4, 0], "6.49.10")], ("MikroTik", "RB4011iGS+", "6.49.10")),
        (" ; AXIS P3225-LV; Network Camera; 9.80.3.1; Mar 11 2021 10:12; 7C1; 1;", "oid:1.3.6.1.4.1.368.1.1", vec![], ("Axis", "AXIS P3225-LV", "9.80.3.1")),
        ("Siemens, SIMATIC S7, CPU-1200, 6ES7 211-1AE40-0XB0, HW: 3, FW: Version V04.02.01, S C-X4N", "oid:1.3.6.1.4.1.4329.6.3", vec![], ("Siemens", "6ES7 211-1AE40-0XB0", "V04.02.01")),
        ("Product: BMX P34 2020 - Ethernet CPU. FwId: 02.90", "oid:1.3.6.1.4.1.3833.1.7", vec![], ("Schneider Electric", "BMX P34 2020", "02.90")),
        ("APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.8.2 PN:apc_hw05_aos_682.bin MN:AP9630 HR:05)", "oid:1.3.6.1.4.1.318.1.3.27", vec![], ("Schneider Electric", "AP9630", "v6.8.2")),
        ("HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT", "oid:1.3.6.1.4.1.11.2.3.9.1", vec![(vec![1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 3, 1], "HP LaserJet MFP M634"), (vec![1, 3, 6, 1, 4, 1, 11, 2, 3, 9, 4, 2, 1, 1, 3, 6, 0], "2411097_064465")], ("HP", "HP LaserJet MFP M634", "2411097_064465")),
    ] {
        let f = snmp_of(descr, object, more, "ro");
        assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str()), want);
    }
}

#[test]
fn cameras_with_and_without_a_login() {
    let l = Logins { web: vec![("viewer".into(), "s3cret".into())], ..Default::default() };
    let mut f = Found::default();
    web::tests::try_axis(&web(|_| (200, "", r#"{"data":{"propertyList":{"Brand":"AXIS","ProdNbr":"P3225-LV","Version":"9.80.3.1"}}}"#.into())), &mut f);
    assert_eq!((f.model.as_str(), f.firmware.as_str()), ("AXIS P3225-LV", "9.80.3.1"));

    let hik = |r: &str| {
        assert!(!r.contains("s3cret"), "the password went out readable");
        if r.contains("username=\"viewer\"") { (200, "", "<DeviceInfo><model>DS-2CD2143G0-I</model><firmwareVersion>V5.5.80</firmwareVersion><firmwareReleasedDate>build 190625</firmwareReleasedDate></DeviceInfo>".into()) } else { (401, "WWW-Authenticate: Digest realm=\"IP Camera\", qop=\"auth\", nonce=\"abc\", algorithm=SHA-256", String::new()) }
    };
    let b = web(hik);
    let mut f = Found::default();
    web::tests::try_hikvision(&b, &Logins::default(), &mut f);
    assert!(f.model.is_empty(), "no login, no answer");
    web::tests::try_hikvision(&b, &l, &mut f);
    assert_eq!((f.model.as_str(), f.firmware.as_str()), ("DS-2CD2143G0-I", "V5.5.80 build 190625"));

    let mut f = Found::default();
    web::tests::try_onvif(&web(|r| {
        assert!(!r.contains("s3cret"), "the password went out readable");
        let t = if r.contains("GetSystemDateAndTime") { "<UTCDateTime><Time><Hour>7</Hour><Minute>5</Minute><Second>4</Second></Time><Date><Year>2026</Year><Month>1</Month><Day>2</Day></Date></UTCDateTime>" } else if r.contains("2026-01-02T07:05:04Z") { "<t:Manufacturer>Acme</t:Manufacturer><t:Model>Cam 1</t:Model><t:FirmwareVersion>1.0.7</t:FirmwareVersion>" } else { "<Fault>NotAuthorized</Fault>" };
        (if t.starts_with("<Fault") { 400 } else { 200 }, "", t.into())
    }), &l, &mut f);
    if !it_ai_crypto::FIPS {
        assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str()), ("Acme", "Cam 1", "1.0.7"));
    }
}

#[test]
fn printers_over_ipp() {
    let mut a = b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nConnection: close\r\n\r\n".to_vec();
    a.extend(web::tests::ipp_answer());
    // Headers and body may come in two writes: answer once, then close.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut s = l.accept().unwrap().0;
        let mut b = [0; 4096];
        let mut got = vec![];
        while !got.ends_with(&[3]) {
            let n = s.read(&mut b).unwrap();
            got.extend(&b[..n]);
        }
        s.write_all(&a).unwrap();
    });
    let mut f = Found::default();
    web::ipp(ME, port, &mut f);
    assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str()), ("HP", "HP LaserJet Pro M404dn", "002_2306A"));
}

#[test]
fn old_encryption_is_seen_and_new_is_not_reported() {
    let hello = |v: u8| vec![0x16, 3, v, 0, 40, 2, 0, 0, 36, 3, v, 1, 1];
    assert_eq!(old_tls(ME, device(vec![hello(1)])), Some("TLS 1.0"));
    assert_eq!(old_tls(ME, device(vec![hello(2)])), Some("TLS 1.1"));
    // "protocol version" alert, what a server that needs 1.2 says.
    assert_eq!(old_tls(ME, device(vec![vec![0x15, 3, 3, 0, 2, 2, 70]])), None);
    let h = hello11();
    assert_eq!(h.len(), 5 + u16::from_be_bytes([h[3], h[4]]) as usize);
    assert_eq!(h.len(), 9 + u16::from_be_bytes([h[7], h[8]]) as usize);
}

#[test]
fn anonymous_ftp() {
    let greet_first = |answers: Vec<&'static str>| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut s = l.accept().unwrap().0;
            let mut b = [0; 512];
            for a in answers {
                s.write_all(a.as_bytes()).unwrap();
                let _ = s.read(&mut b);
            }
        });
        port
    };
    assert!(ftp_anonymous(ME, greet_first(vec!["220 hi\r\n", "331 password\r\n", "230 in\r\n"])));
    assert!(!ftp_anonymous(ME, greet_first(vec!["220 hi\r\n", "331 password\r\n", "530 no\r\n"])));
    assert_eq!(after("name FTP server (MikroTik 6.48.6) ready", "(MikroTik ").map(|v| v.trim_end_matches(')')), Some("6.48.6"));
}

#[test]
fn only_where_the_admin_said_so() {
    let r = |v: Value| run(&v).unwrap_err();
    assert!(r(json!({"ip": "10.0.0.1", "class": "it"})).contains("mode"));
    assert!(r(json!({"ip": "10.0.0.1", "class": "ot", "mode": "map"})).contains("mode"));
    assert!(r(json!({"ip": "203.0.113.9", "class": "it", "mode": "fingerprint"})).contains("subnets"));
    assert!(r(json!({"ip": "host.example", "mode": "fingerprint"})).contains("IPv4"));
}

/// Against a real SNMP daemon: `SNMP_LIVE=<ip>:<port>`, `SNMP_LOGINS=<the logins of a request>`.
#[test]
#[ignore = "needs a device"]
fn a_real_device() {
    let at: std::net::SocketAddrV4 = std::env::var("SNMP_LIVE").unwrap().parse().unwrap();
    for x in serde_json::from_str::<Vec<Value>>(&std::env::var("SNMP_LOGINS").unwrap()).unwrap() {
        let (l, unknown) = logins(&json!({"logins": [x]}));
        let mut f = Found::default();
        let s = snmp(*at.ip(), at.port(), &l, &mut f);
        println!("{x} unknown={unknown} answered={} {:?} {:?}", s.is_some(), f.os, f.problems);
        if std::env::var("SNMP_SWITCH").is_ok() {
            println!("{}", s.and_then(|mut s| switch::read(&mut s, false)).map_or("nothing".into(), |v| format!("{v:#}")));
        }
    }
}

/// The tables of a Cisco switch: a phone it knows by CDP, a camera by LLDP, a computer behind a port,
/// and what only its ARP table has.
#[test]
fn what_a_switch_knows_is_connected() {
    let o = |base: &[u32], more: &[u32]| [base, more].concat();
    let (names, addresses, arp) = ([1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1], [1, 3, 6, 1, 2, 1, 2, 2, 1, 6], [1, 3, 6, 1, 2, 1, 4, 22, 1, 2]);
    let (bridge, fdb) = ([1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2], [1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2]);
    let (lldp, cdp) = ([1, 0, 8802, 1, 1, 2, 1], [1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1]);
    let camera = |c: u32| o(&lldp, &[4, 1, 1, c, 900, 2, 1]);
    let inventory = |c: u32| o(&lldp, &[5, 4795, 1, 3, 3, 1, c, 900, 2, 1]);
    let port = fake("ro", vec![
        (SYS_DESCR.to_vec(), "a switch"),
        (o(&names, &[10101]), "Gi1/0/1"), (o(&names, &[10102]), "Gi1/0/2"),
        (o(&addresses, &[10101]), "hex:001122334455"),
        (o(&bridge, &[1]), "int:10101"), (o(&bridge, &[2]), "int:10102"),
        (o(&fdb, &[0xac, 0xcc, 0x8e, 1, 2, 3]), "int:2"), (o(&fdb, &[0, 0x1b, 0x63, 1, 2, 3]), "int:1"), (o(&fdb, &[0, 0x1b, 0x63, 1, 2, 4]), "int:1"),
        // Itself, and one it does not know the port of.
        (o(&fdb, &[0, 0x11, 0x22, 0x33, 0x44, 0x55]), "int:1"), (o(&fdb, &[0, 0x1b, 0x63, 9, 9, 9]), "int:0"),
        (o(&lldp, &[3, 7, 1, 3, 2]), "Gi1/0/2"),
        (camera(4), "int:4"), (camera(5), "hex:accc8e010203"), (camera(6), "int:3"), (camera(7), "hex:accc8e010203"), (camera(9), "axis-lobby"), (camera(10), "Linux"),
        (o(&lldp, &[4, 2, 1, 3, 900, 2, 1, 1, 4, 203, 0, 113, 7]), "int:2"),
        (inventory(3), "9.80.3.1"), (inventory(5), "Axis"), (inventory(6), "P3225-LV"),
        (o(&cdp, &[4, 10101, 1]), "hex:cb007108"), (o(&cdp, &[5, 10101, 1]), "sip88xx.12-8-1"), (o(&cdp, &[6, 10101, 1]), "SEP001B63010203"), (o(&cdp, &[8, 10101, 1]), "Cisco IP Phone 8841"),
        (o(&arp, &[1, 203, 0, 113, 8]), "hex:001b63010203"), (o(&arp, &[1, 198, 51, 100, 4]), "hex:001c06aabbcc"), (o(&arp, &[1, 198, 51, 100, 255]), "hex:ffffffffffff"),
    ]);
    let (mut s, _) = Snmp::open(ME, port, "ro").unwrap();
    let v = switch::read(&mut s, true).unwrap();
    let near = |i: usize| ["by", "port", "mac", "ip", "name", "maker", "model", "firmware"].map(|k| v["near"][i][k].as_str().unwrap().to_string());
    assert_eq!(near(0), ["lldp", "Gi1/0/2", "ac:cc:8e:01:02:03", "203.0.113.7", "axis-lobby", "Axis", "P3225-LV", "9.80.3.1"]);
    assert_eq!(near(1), ["cdp", "Gi1/0/1", "", "203.0.113.8", "SEP001B63010203", "Cisco", "IP Phone 8841", "sip88xx.12-8-1"]);
    assert_eq!(v["ports"], json!([{"mac": "00:1b:63:01:02:03", "port": "Gi1/0/1", "n": 2}, {"mac": "00:1b:63:01:02:04", "port": "Gi1/0/1", "n": 2}, {"mac": "ac:cc:8e:01:02:03", "port": "Gi1/0/2", "n": 1}]));
    assert_eq!(v["arp"], json!([{"ip": "198.51.100.4", "mac": "00:1c:06:aa:bb:cc", "local": false}, {"ip": "203.0.113.8", "mac": "00:1b:63:01:02:03", "local": false}]));
    assert_eq!(v["cut"], false);

    let (mut s, _) = Snmp::open(ME, fake("ro", vec![(SYS_DESCR.to_vec(), "a printer")]), "ro").unwrap();
    assert!(switch::read(&mut s, false).is_none());
}

#[test]
fn a_linksys_router_says_its_model_and_firmware_without_a_login() {
    let base = web(|r| match r {
        r if r.starts_with("POST /JNAP/") && r.ends_with("{}") => (200, "", r#"{"result":"OK","output":{"manufacturer":"Linksys","modelNumber":"WHW03","hardwareVersion":"1","serialNumber":"x","firmwareVersion":"1.1.13.202617"}}"#.into()),
        _ => (404, "", String::new()),
    });
    let mut f = Found::default();
    web::tests::try_linksys(&base, &mut f);
    assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str()), ("Linksys", "WHW03", "1.1.13.202617"));
    let base = web(|_| (200, "", r#"{"result":"_ErrorUnauthorized"}"#.into()));
    let mut f = Found::default();
    web::tests::try_linksys(&base, &mut f);
    assert!(f.maker.is_empty() && f.sources.is_empty());
}

#[test]
fn a_cable_modem_by_the_docsis_description() {
    let f = snmp_of("Sagemcom Wireless Gateway <<HW_REV: V1.0; VENDOR: SAGEMCOM; BOOTR: 2.4.0; SW_REV: 3.428.0; MODEL: F@ST3686>>", "1.3.6.1.4.1.4413.2.1.6", vec![], "public");
    assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str()), ("SAGEMCOM", "F@ST3686", "3.428.0"));
}

#[test]
fn another_device_with_the_address_is_not_asked() {
    // Nothing known of the address, or no hardware address given: go on.
    assert_eq!(same_device(ME, &json!({"mac": "02:00:00:00:00:01"})), Ok(false));
    assert_eq!(same_device(ME, &json!({})), Ok(false));
    // This machine refuses or takes a connection: it is there.
    assert_eq!(reach(ME), "answers");
}

/// A screen server: it greets first, then answers the version with `then`.
fn screen(hello: &'static [u8], then: &'static [u8]) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut s = l.accept().unwrap().0;
        s.write_all(hello).unwrap();
        let mut b = [0; 64];
        if s.read(&mut b).unwrap_or(0) > 0 {
            let _ = s.write_all(then);
            assert_eq!(s.read(&mut b).unwrap_or(0), 0, "more than its version was sent");
        }
    });
    port
}

#[test]
fn a_screen_anyone_may_view_is_told_from_one_with_a_password() {
    let weak = |hello, then| {
        let mut f = Found::default();
        panel::vnc(ME, screen(hello, then), &mut f);
        f.weak.first().map(|w| w.0)
    };
    assert_eq!(weak(b"RFB 003.008\n", &[2, 2, 1]), Some("vnc-open"));
    assert_eq!(weak(b"RFB 003.008\n", &[1, 2]), Some("vnc"));
    assert_eq!(weak(b"RFB 003.003\n", &[0, 0, 0, 1]), Some("vnc-open"));
    assert_eq!(weak(b"RFB 003.003\n", &[0, 0, 0, 2]), Some("vnc"));
    assert_eq!(weak(b"RFB 003.008\n", &[0]), Some("vnc"), "it refused");
    assert_eq!(weak(b"SSH-2.0-whatever\r\n", &[]), None);
    assert!(panel::is_weintek("Weintek Labs") && !panel::is_weintek("Schneider Electric"));
}
