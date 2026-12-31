// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! On a real Windows. Those marked `ignored` use its screen, monitor mode and firewall:
//! .github/workflows/extra-screen-windows.yml runs them, as an ordinary agent and as a service.
use super::decode::{At, Decoder};
use super::{common::Ask, desk, listen, player::Player, state};
use crate::h264::Encoder;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn picture(w: u32, h: u32, color: [u8; 3], i: u32) -> image::RgbImage {
    // A block that moves, so every frame differs.
    let x0 = (i * 16) % (w - 64);
    image::RgbImage::from_fn(w, h, |x, y| if y < 64 && x >= x0 && x < x0 + 64 { image::Rgb([128, 128, 128]) } else { image::Rgb(color) })
}

fn film(w: u32, h: u32, n: u32, color: impl Fn(u32) -> [u8; 3], key: impl Fn(u32) -> bool) -> Vec<Vec<u8>> {
    let mut e = Encoder::new(w, h, 60).unwrap();
    (0..n).map(|i| [e.encode(&picture(w, h, color(i), i), key(i)).unwrap(), super::h264::END.to_vec()].concat()).collect()
}

#[test]
fn each_frame_comes_out_as_it_goes_in() {
    let (w, h) = (1280, 720);
    let mut d = Decoder::new(None).unwrap();
    for (i, f) in film(w, h, 30, |_| [200, 30, 30], |i| i == 0).iter().enumerate() {
        let n = d
            .decode(f, &mut |at, s| {
                assert_eq!((s.part.2, s.part.3), (w, h), "{s:?}");
                let At::Memory(b) = at else { panic!("not in memory") };
                // The middle, in the encoder's BT.709 colors.
                let y = b[(s.stride * 360 + 640) as usize];
                assert!((60..85).contains(&y), "luma {y}");
                Ok(())
            })
            .unwrap();
        assert_eq!(n, 1, "frame {i}");
    }
}

// ---- as the Mac ----

#[derive(Debug)]
struct Any;
impl rustls::client::danger::ServerCertVerifier for Any {
    fn verify_server_cert(&self, c: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        assert_eq!(it_ai_crypto::sha256_hex(c), listen::fingerprint().unwrap());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn connect(port: u64, ticket: &str) -> (Tls, Value) {
    let c = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(Any)).with_no_client_auth();
    let s = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
    s.set_nodelay(true).unwrap();
    let mut t = Tls::new(rustls::ClientConnection::new(Arc::new(c), "extra-screen.it-ai".try_into().unwrap()).unwrap(), s);
    t.write_all(format!("{ticket}\n").as_bytes()).unwrap();
    let v = line(&mut t);
    (t, v)
}

fn line(t: &mut Tls) -> Value {
    let mut l = vec![];
    let mut b = [0u8];
    while t.read(&mut b).unwrap_or(0) == 1 && b[0] != b'\n' {
        l.push(b[0]);
    }
    serde_json::from_slice(&l).unwrap_or(Value::Null)
}

/// What the agent said last, after any "keyframe".
fn ended(t: &mut Tls) -> Value {
    loop {
        let v = line(t);
        if v["event"] != "keyframe" {
            return v;
        }
    }
}

fn call(v: Value) -> Value {
    let (st, r) = state::call(&v);
    println!("{v} -> {st} {}", r.to_string().chars().take(1500).collect::<String>());
    r
}

fn wait(what: &str, secs: u64, mut f: impl FnMut() -> bool) -> Duration {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(secs), "{what}");
        std::thread::sleep(Duration::from_millis(30));
    }
    println!("{what}: after {:?}", t.elapsed());
    t.elapsed()
}

/// PowerShell at the screen, as the person there: what it printed.
fn there(script: &str) -> String {
    let f = std::env::temp_dir().join(format!("it-ai-xs-{}.txt", it_ai_crypto::hex(&it_ai_crypto::random_bytes::<6>().unwrap())));
    let out = std::fs::File::create(&f).unwrap();
    let e = out.try_clone().unwrap();
    let (mut p, _) = crate::runas::spawn(&format!("powershell -NoProfile -Command \"{script}\""), None, out, e).unwrap();
    p.wait();
    let s = std::fs::read_to_string(&f).unwrap();
    let _ = std::fs::remove_file(&f);
    s.trim().to_string()
}

const SIGHT: &str = "Add-Type -AssemblyName System.Drawing,System.Windows.Forms; $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=New-Object Drawing.Bitmap $s.Width,$s.Height; $g=[Drawing.Graphics]::FromImage($b); $g.CopyFromScreen(0,0,0,0,$b.Size); foreach($p in @(@(2,2),@([int]($s.Width/2),[int]($s.Height/2)),@(($s.Width-3),($s.Height-3)))) { $c=$b.GetPixel($p[0],$p[1]); Write-Output ('{0},{1},{2}' -f $c.R,$c.G,$c.B) }";

/// The colors at a corner, in the middle and at the corner across.
fn sight() -> Vec<[u8; 3]> {
    let s = there(SIGHT);
    let v: Vec<[u8; 3]> = s.lines().filter_map(|l| l.trim().split(',').map(|x| x.parse().ok()).collect::<Option<Vec<u8>>>()?.try_into().ok()).collect();
    assert_eq!(v.len(), 3, "{s}");
    v
}

fn close(a: [u8; 3], b: [u8; 3]) -> bool {
    a.iter().zip(b).all(|(a, b)| a.abs_diff(b) < 14)
}

const RED: [u8; 3] = [200, 30, 30];
const GREEN: [u8; 3] = [20, 160, 60];

fn stops() -> Vec<Value> {
    call(json!({"op": "poll", "since": 0, "by": "t"}))["events"].as_array().unwrap().iter().filter(|e| e["event"] == "stop").cloned().collect()
}

fn rule() -> bool {
    std::process::Command::new("netsh").args(["advfirewall", "firewall", "show", "rule", "name=IT-AI extra screen", "verbose"]).output().map(|o| {
        let t = String::from_utf8_lossy(&o.stdout).into_owned();
        println!("{t}");
        o.status.success() && t.contains("8768-8777") && t.contains("LocalSubnet")
    }).unwrap()
}

#[test]
#[ignore = "uses the screen"]
fn from_turning_on_to_turning_off() {
    it_ai_crypto::tls::install_default();
    println!("service: {}", crate::winsession::is_session0());
    let s = call(json!({"op": "status"}));
    assert_eq!((&s["ready"], &s["enabled"]), (&json!(false), &json!(false)));
    assert!(!rule());
    call(json!({"op": "enable"}));
    wait("set up", 30, || call(json!({"op": "status"}))["setting_up"] == false);
    let s = call(json!({"op": "status"}));
    assert_eq!(s["ready"], true, "{}", s["missing"]);
    assert!(s["scale"].as_f64().unwrap() >= 1.0 && !s["addresses"].as_array().unwrap().is_empty() && s["locked"] == false);
    assert!(rule(), "the firewall's rule");
    let o = std::process::Command::new("icacls").arg(super::dir().join("extra-screen.key")).output().unwrap();
    println!("{}", String::from_utf8_lossy(&o.stdout));

    // The picture.
    let o = call(json!({"op": "open", "by": "t"}));
    let (ticket, port) = (o["ticket"].as_str().unwrap().to_string(), o["addresses"][0]["port"].as_u64().unwrap());
    let (_, bad) = connect(port, "nonsense");
    assert_eq!(bad["reason"], "ticket");
    let (w, h) = (o["current_mode"].as_str().unwrap().split('@').next().unwrap()).split_once('x').map(|(a, b)| (a.parse::<u32>().unwrap() & !1, b.parse::<u32>().unwrap() & !1)).unwrap();
    let before = sight();
    println!("before: {before:?}");
    let f = film(w, h, 60, |i| if i < 30 { RED } else { GREEN }, |i| i == 0 || i == 30);
    let (mut t, ok) = connect(port, &ticket);
    assert_eq!(ok["ok"], true, "{ok}");
    for x in &f[..30] {
        t.write_all(x).unwrap();
        t.flush().unwrap();
        std::thread::sleep(Duration::from_millis(16));
    }
    wait("red all over the screen", 20, || sight().iter().skip(1).all(|c| close(*c, RED)));
    // Nothing new for a while: it stays.
    std::thread::sleep(Duration::from_secs(2));
    for x in &f[30..] {
        t.write_all(x).unwrap();
        t.flush().unwrap();
        std::thread::sleep(Duration::from_millis(16));
    }
    wait("green all over the screen", 20, || sight().iter().skip(1).all(|c| close(*c, GREEN)));
    println!("in front: {}", there("Add-Type -Name U -Namespace W -MemberDefinition '[DllImport(\\\"user32.dll\\\")] public static extern IntPtr GetForegroundWindow(); [DllImport(\\\"user32.dll\\\")] public static extern int GetWindowTextW(IntPtr h, [MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder s, int n);'; $s=New-Object Text.StringBuilder 200; [void][W.U]::GetWindowTextW([W.U]::GetForegroundWindow(),$s,200); $s.ToString()"));

    // Esc at the computer.
    there("(New-Object -ComObject WScript.Shell).SendKeys('{ESC}')");
    let e = ended(&mut t);
    assert_eq!((&e["event"], &e["reason"]), (&json!("ended"), &json!("device")), "{e}");
    assert!(sight().iter().skip(1).any(|c| !close(*c, GREEN)), "the desktop is back");
    assert_eq!(connect(port, &ticket).1["reason"], "device", "it stays ended");
    assert_eq!(call(json!({"op": "open", "by": "t", "reconnect": true}))["ended_at_device"], true);

    // Another mode, and back at the end.
    let was = o["current_mode"].as_str().unwrap().to_string();
    let modes: Vec<String> = o["modes"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap().to_string()).collect();
    match modes.iter().find(|m| **m != was) {
        None => println!("NOT TESTED: this monitor has one mode"),
        Some(m) => {
            let ticket = call(json!({"op": "open", "by": "t", "mode": m}))["ticket"].as_str().unwrap().to_string();
            let (mut t, ok) = connect(port, &ticket);
            assert_eq!(ok["ok"], true);
            for x in &f[..30] {
                t.write_all(x).unwrap();
            }
            t.flush().unwrap();
            wait("the mode", 5, || call(json!({"op": "status"}))["current_mode"] == json!(m));
            wait("red in the other mode", 20, || close(sight()[1], RED));
            call(json!({"op": "close"}));
            assert_eq!(ended(&mut t)["reason"], "mac");
            assert_eq!(call(json!({"op": "status"}))["current_mode"], json!(was));
        }
    }

    // The connection goes: ten seconds, then the picture does.
    let ticket = call(json!({"op": "open", "by": "t"}))["ticket"].as_str().unwrap().to_string();
    let (mut t, _) = connect(port, &ticket);
    t.write_all(&f[..30].concat()).unwrap();
    t.flush().unwrap();
    wait("red again", 20, || close(sight()[1], RED));
    // Without TLS's own goodbye.
    let _ = socket2::SockRef::from(&t.sock).set_linger(Some(Duration::ZERO));
    let n = stops().len();
    drop(t);
    let gone = wait("the grace", 20, || stops().len() > n);
    assert!(gone > Duration::from_secs(7), "{gone:?}");
    assert_eq!(stops().last().unwrap()["why"], "connection");

    call(json!({"op": "disable"}));
    assert!(!rule(), "the rule is gone");
    assert!(TcpStream::connect(("127.0.0.1", port as u16)).is_err(), "the port is closed");
}

#[test]
#[ignore = "changes the monitor's mode"]
fn a_killed_agent_leaves_the_monitor_as_it_was() {
    const CHILD: &str = "IT_AI_XS_CHILD";
    let d = desk::Desk::find().expect("someone at the screen");
    let s = d.display(&Ask::Read).unwrap();
    let Some(other) = s.modes.iter().find(|m| m.id != s.current) else {
        println!("NOT TESTED: one mode");
        return;
    };
    if std::env::var_os(CHILD).is_some() {
        d.display(&Ask::Set { connector: s.connector.clone(), mode: other.id.clone(), scale: None }).unwrap();
        println!("\nset");
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    let mut c = std::process::Command::new(std::env::current_exe().unwrap()).args(["a_killed_agent_leaves", "--ignored", "--nocapture"]).env(CHILD, "1").stdout(std::process::Stdio::piped()).spawn().unwrap();
    assert!(BufReader::new(c.stdout.take().unwrap()).lines().map_while(Result::ok).any(|l| l == "set"));
    let now = || d.display(&Ask::Read).unwrap().current;
    assert_eq!(now(), other.id);
    c.kill().unwrap();
    wait("the monitor is back", 10, || now() == s.current);
}

/// Prints how fast it is; how fast it has to be depends on the machine.
#[test]
#[ignore = "uses the screen"]
fn keeps_up_at_1080p60() {
    use windows_sys::Win32::Graphics::Gdi::{GetDC, GetPixel};
    let f = film(1920, 1080, 300, |i| if (i / 10) % 2 == 0 { RED } else { GREEN }, |i| i == 0);
    let d = desk::Desk::find().expect("someone at the screen");
    let p = Player::start(&d, None).unwrap();
    let start = Instant::now();
    let red = |i: usize| (i / 10) % 2 == 0;
    let mut lag = vec![];
    let session0 = crate::winsession::is_session0();
    let dc = unsafe { GetDC(std::ptr::null_mut()) } as isize;
    let seen = Arc::new(std::sync::Mutex::new(vec![]));
    let (s2, stop) = (seen.clone(), Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let st = stop.clone();
    let watch = std::thread::spawn(move || {
        let mut last = None;
        while !session0 && !st.load(std::sync::atomic::Ordering::Relaxed) {
            let c = unsafe { GetPixel(dc as _, 400, 500) };
            let now = match (c & 255, (c >> 8) & 255) {
                (150.., ..=80) => Some(true),
                (..=80, 120..) => Some(false),
                _ => None,
            };
            if now.is_some() && now != last {
                last = now;
                s2.lock().unwrap().push((start.elapsed(), now.unwrap()));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let mut sent = vec![];
    for (i, x) in f.iter().enumerate() {
        std::thread::sleep((Duration::from_micros(16_667) * i as u32).saturating_sub(start.elapsed()));
        if i % 10 == 0 {
            sent.push((start.elapsed(), red(i)));
        }
        p.show(super::h264::Frame { data: x.clone(), key: i == 0 });
    }
    std::thread::sleep(Duration::from_millis(400));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    watch.join().unwrap();
    assert_eq!(p.over(), None);
    for (at, color) in sent.iter().skip(3) {
        if let Some((t, _)) = seen.lock().unwrap().iter().find(|(t, c)| t >= at && c == color) {
            lag.push((*t - *at).as_secs_f64() * 1000.0);
        }
    }
    lag.sort_by(f64::total_cmp);
    println!("1920x1080 at 60: {} of 300 frames dropped; from the agent to the screen: median {:.1} ms, most {:.1} ms, of {} changes", p.dropped(), lag.get(lag.len() / 2).unwrap_or(&f64::NAN), lag.last().unwrap_or(&f64::NAN), lag.len());
}
