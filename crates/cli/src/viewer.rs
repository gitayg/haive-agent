// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// `itai camera <device>`, `itai screen --save`, and `itai screen` on a device whose agent or hub is
// too old for the live screen (live.rs) — watch a device's screen or camera, end to end.
//
// Frames are the device's JPEG snapshots (`/frame`, `/camera?index=N`), fetched one after another
// through `Controller::call_device` marked private: LAN-direct or end to end (E2E1), never the hub
// relay, so the hub carries them sealed and cannot see them. They are shown in a page this
// process serves on 127.0.0.1 only, under a random path, and opened in the local browser. The
// page and the frames come from this machine, not from the hub.
//
// `--save FILE` takes one frame, writes it and exits. On a device under strict governance a
// viewer's frames are audited as a first record plus a summary every 30 s (agent 3.31.0).
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use it_ai_direct::{Controller, Op};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type R = Result<(), Box<dyn std::error::Error>>;

const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
/// Frames fetched at once: one waits on the device while the other travels.
const IN_FLIGHT: usize = 2;

#[derive(Clone, Copy, PartialEq)]
pub enum Source {
    Screen,
    Camera(u32),
}

impl Source {
    fn op(self) -> Op {
        match self {
            Source::Screen => Op::get("frame"),
            Source::Camera(i) => Op::get("camera").query("index", i.to_string()),
        }
        .private()
        .timeout(FRAME_TIMEOUT)
    }

    fn name(self) -> &'static str {
        match self {
            Source::Screen => "screen",
            Source::Camera(_) => "camera",
        }
    }
}

pub struct Opts {
    pub fps: f64,
    pub port: u16,
    pub open: bool,
    pub save: Option<String>,
}

#[derive(Default)]
struct Latest {
    jpeg: Vec<u8>,
    seq: u64,
    error: String,
    frames: u64,
    started: Option<Instant>,
}

async fn fetch(ctl: &Controller, target: &str, src: Source) -> Result<Vec<u8>, String> {
    let r = ctl.call_device(target, src.op()).await?;
    let st = r.status();
    let ctype = r.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let b = r.bytes().await.map_err(|e| e.to_string())?;
    if st.is_success() && ctype.starts_with("image/") {
        return Ok(b.to_vec());
    }
    let text = String::from_utf8_lossy(&b);
    let text = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("error").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_else(|| text.chars().take(300).collect());
    Err(format!("HTTP {}: {text}", st.as_u16()))
}

pub async fn run(ctl: &Controller, target: &str, src: Source, o: Opts) -> R {
    if let Some(path) = &o.save {
        let jpeg = fetch(ctl, target, src).await?;
        std::fs::write(path, &jpeg)?;
        println!("saved {} bytes → {path}", jpeg.len());
        return Ok(());
    }
    // The first frame before anything else: a refusal is reported here, not in a browser.
    let first = fetch(ctl, target, src).await?;
    let latest = Arc::new(Mutex::new(Latest { jpeg: first, seq: 1, frames: 1, started: Some(Instant::now()), ..Default::default() }));

    let listener = TcpListener::bind(("127.0.0.1", o.port)).await?;
    let port = listener.local_addr()?.port();
    let secret = it_ai_crypto::hex(&it_ai_crypto::random_bytes::<16>().map_err(|e| e.to_string())?);
    let url = format!("http://127.0.0.1:{port}/{secret}/");
    eprintln!("itai: {} of {target}, end to end, at {url}", src.name());
    eprintln!("itai: Ctrl-C ends it");
    if o.open {
        open_browser(&url);
    }

    let title = format!("{} — {target}", src.name());
    let serve = async {
        loop {
            let Ok((sock, _)) = listener.accept().await else { continue };
            let latest = latest.clone();
            let (secret, title) = (secret.clone(), title.clone());
            tokio::task::spawn_local(async move {
                let _ = serve_one(sock, port, &secret, &title, &latest).await;
            });
        }
    };

    let interval = Duration::from_secs_f64(1.0 / o.fps.clamp(0.1, 15.0));
    let fetcher = |slot: usize| {
        let latest = latest.clone();
        async move {
            tokio::time::sleep(interval.mul_f64(slot as f64 / IN_FLIGHT as f64)).await;
            loop {
                let t0 = Instant::now();
                match fetch(ctl, target, src).await {
                    Ok(jpeg) => {
                        let mut l = latest.lock().unwrap();
                        l.jpeg = jpeg;
                        l.seq += 1;
                        l.frames += 1;
                        l.error.clear();
                    }
                    Err(e) => {
                        {
                            let mut l = latest.lock().unwrap();
                            if l.error != e {
                                eprintln!("itai: {e}");
                            }
                            l.error = e;
                        }
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
                let spent = t0.elapsed();
                let gap = interval.mul_f64(IN_FLIGHT as f64);
                if spent < gap {
                    tokio::time::sleep(gap - spent).await;
                }
            }
        }
    };
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            tokio::join!(serve, fetcher(0), fetcher(1));
        })
        .await;
    Ok(())
}

/// One request to the local page. Only `127.0.0.1:<port>` / `localhost:<port>` as the Host (a
/// web page elsewhere cannot rebind its name to it) and only under the random path.
async fn serve_one(mut sock: tokio::net::TcpStream, port: u16, secret: &str, title: &str, latest: &Mutex<Latest>) -> std::io::Result<()> {
    let mut buf = vec![0u8; 8192];
    let mut n = 0;
    loop {
        let k = sock.read(&mut buf[n..]).await?;
        if k == 0 {
            return Ok(());
        }
        n += k;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") || n == buf.len() {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let path = first.split(' ').nth(1).unwrap_or("");
    let host = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default();
    let host_ok = host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}");
    let base = format!("/{secret}/");
    let (status, ctype, body): (&str, &str, Vec<u8>) = if !host_ok || !path.starts_with(&base) || !first.starts_with("GET ") {
        ("404 Not Found", "text/plain", b"not found".to_vec())
    } else {
        let rest = path[base.len()..].split('?').next().unwrap_or("");
        match rest {
            "" => ("200 OK", "text/html; charset=utf-8", page(title).into_bytes()),
            "frame.jpg" => {
                let l = latest.lock().unwrap();
                ("200 OK", "image/jpeg", l.jpeg.clone())
            }
            "status" => {
                let l = latest.lock().unwrap();
                let secs = l.started.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0).max(1.0);
                let v = serde_json::json!({"seq": l.seq, "error": l.error, "fps": (l.frames as f64 / secs * 10.0).round() / 10.0});
                ("200 OK", "application/json", v.to_string().into_bytes())
            }
            _ => ("404 Not Found", "text/plain", b"not found".to_vec()),
        }
    };
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(hdr.as_bytes()).await?;
    sock.write_all(&body).await?;
    sock.shutdown().await
}

fn page(title: &str) -> String {
    let title = title.replace(['<', '>', '&', '"'], "_");
    format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<style>html,body{{margin:0;background:#111;color:#ccc;font:13px system-ui,sans-serif;height:100%}}
#bar{{position:fixed;top:0;left:0;right:0;padding:4px 8px;background:#000a}}
img{{display:block;max-width:100vw;max-height:100vh;margin:auto}}</style></head>
<body><div id="bar">{title} · end to end · <span id="st">…</span></div><img id="f" alt="">
<script>
const f=document.getElementById('f'),st=document.getElementById('st');let seq=0;
async function tick(){{try{{const s=await (await fetch('status')).json();
st.textContent=s.error?('error: '+s.error):(s.fps+' frames/s');
if(s.seq!==seq){{seq=s.seq;await new Promise(r=>{{f.onload=f.onerror=r;f.src='frame.jpg?'+seq}});}}
}}catch(e){{st.textContent='viewer stopped';return}}setTimeout(tick,100)}}tick();
</script></body></html>"#
    )
}

pub(crate) fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let mut c = std::process::Command::new("open");
    #[cfg(target_os = "macos")]
    c.arg(url);
    #[cfg(windows)]
    let mut c = std::process::Command::new("cmd");
    #[cfg(windows)]
    c.args(["/C", "start", "", url]);
    #[cfg(not(any(target_os = "macos", windows)))]
    let mut c = std::process::Command::new("xdg-open");
    #[cfg(not(any(target_os = "macos", windows)))]
    c.arg(url);
    // What the browser prints is not this program's.
    let r = c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    if r.is_err() {
        eprintln!("itai: open {url} in a browser");
    }
}
