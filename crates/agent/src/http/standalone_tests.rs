//! A standalone agent (no relay enrollment): the LAN needs its password, and with no
//! share its file endpoints reach only the user's home. A relay-enrolled one is unchanged.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tiny_http::{Header, Request, TestRequest};

use super::{authorized, handle, in_home, resolve_path, Config};

const LAN: &str = "192.168.1.50:40000";

fn cfg(password: &str, share: &str, direct_token: &str) -> Config {
    Config {
        password: password.to_string(),
        port: 0,
        quality: 60,
        max_width: 1600,
        exec_enabled: false,
        tls: false,
        share: share.to_string(),
        grabber: crate::capture::Grabber { index: 0 },
        cert: None,
        cert_mldsa: None,
        direct_token: direct_token.to_string(),
    }
}

fn lan_req(path: &str, basic: Option<&str>) -> Request {
    let mut t = TestRequest::new().with_remote_addr(LAN.parse::<SocketAddr>().unwrap()).with_path(path);
    if let Some(userpass) = basic {
        use base64::Engine;
        let v = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(userpass));
        t = t.with_header(Header::from_bytes("Authorization", v.as_bytes()).unwrap());
    }
    t.into()
}

#[test]
fn a_standalone_agent_refuses_a_lan_request_without_its_password() {
    let c = cfg("s3cret", "", "");
    assert!(!authorized(&lan_req("/exec", None), &c), "no credentials");
    assert!(!authorized(&lan_req("/exec", Some("admin:wrong")), &c), "wrong password");
    assert!(!authorized(&lan_req("/exec?dtok=", None), &c), "an empty dtok is not a token");
    assert!(authorized(&lan_req("/exec", Some("admin:s3cret")), &c), "the password");
}

#[test]
fn a_standalone_agent_with_no_password_refuses_every_lan_request() {
    let c = cfg("", "", "");
    for path in ["/exec", "/download", "/", "/frame"] {
        assert!(!authorized(&lan_req(path, None), &c), "{path}");
        assert!(!authorized(&lan_req(path, Some("admin:")), &c), "{path} with an empty password");
    }
}

#[test]
fn a_relay_enrolled_agent_is_authorized_as_before() {
    let c = cfg("", "", "tok-123");
    assert!(!authorized(&lan_req("/exec", None), &c));
    assert!(!authorized(&lan_req("/exec?dtok=nope", None), &c));
    assert!(authorized(&lan_req("/exec?dtok=tok-123", None), &c));
    assert!(!authorized(&lan_req("/exec", Some("admin:")), &c), "no password set: Basic never matches");
    let c = cfg("pw", "", "tok-123");
    assert!(authorized(&lan_req("/exec", Some("admin:pw")), &c));
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("it-ai-standalone-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn in_home_keeps_paths_under_home() {
    let base = scratch("inhome");
    let home = base.join("home");
    std::fs::create_dir_all(home.join("docs")).unwrap();
    std::fs::write(home.join("docs/a.txt"), b"a").unwrap();
    std::fs::write(base.join("outside.txt"), b"x").unwrap();
    let ok = |p: &str| in_home(&home, p).unwrap_or_else(|| panic!("{p} refused"));
    assert_eq!(ok("docs/a.txt"), home.join("docs/a.txt"));
    assert_eq!(ok(""), home);
    assert_eq!(ok("~/docs/a.txt"), home.join("docs/a.txt"));
    let abs = home.join("docs/a.txt").to_string_lossy().to_string();
    assert_eq!(ok(&abs), PathBuf::from(&abs), "an absolute path inside home");
    assert_eq!(ok("docs/new.txt"), home.join("docs/new.txt"), "a file still to be written");
    let outside = base.join("outside.txt").to_string_lossy().to_string();
    for bad in [outside.as_str(), "../outside.txt", "docs/../../outside.txt", "~/../outside.txt", "missing/dir/f"] {
        assert!(in_home(&home, bad).is_none(), "{bad}");
    }
    #[cfg(not(windows))]
    for bad in ["/etc/passwd", "C:\\Windows\\win.ini", "C:/Windows", "\\\\host\\share\\f"] {
        assert!(in_home(&home, bad).is_none(), "{bad}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&base, home.join("escape")).unwrap();
        assert!(in_home(&home, "escape/outside.txt").is_none(), "a link out of home");
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// A directory inside the agent's real home, and a file and directory outside it.
struct Dirs {
    inside: PathBuf,
    outside_dir: PathBuf,
    outside_file: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let inside = crate::agenthome::get().join(format!(".it-ai-sandbox-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&inside);
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::write(inside.join("in.txt"), b"inside").unwrap();
        #[cfg(windows)]
        let (outside_dir, outside_file) = (PathBuf::from("C:\\Windows"), PathBuf::from("C:\\Windows\\win.ini"));
        #[cfg(not(windows))]
        let (outside_dir, outside_file) = {
            let d = scratch(tag);
            std::fs::write(d.join("out.txt"), b"outside").unwrap();
            (d.clone(), d.join("out.txt"))
        };
        assert!(!std::fs::canonicalize(&outside_dir).unwrap().starts_with(std::fs::canonicalize(crate::agenthome::get()).unwrap()));
        Dirs { inside, outside_dir, outside_file }
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.inside);
        #[cfg(not(windows))]
        let _ = std::fs::remove_dir_all(&self.outside_dir);
    }
}

fn serve(c: Config) -> u16 {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        let (tx, _rx) = std::sync::mpsc::channel();
        for req in server.incoming_requests() {
            handle(req, &c, &tx);
        }
    });
    port
}

fn enc(p: &Path) -> String {
    p.to_string_lossy().bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn call(r: Result<ureq::Response, ureq::Error>) -> (u16, String) {
    match r {
        Ok(r) => (r.status(), r.into_string().unwrap()),
        Err(ureq::Error::Status(code, r)) => (code, r.into_string().unwrap()),
        Err(e) => panic!("{e}"),
    }
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or_else(|_| panic!("not JSON: {s}"))
}

fn get(port: u16, pq: &str) -> (u16, String) {
    call(ureq::get(&format!("http://127.0.0.1:{port}{pq}")).timeout(Duration::from_secs(10)).call())
}

fn upload(port: u16, dir: &Path, name: &str) -> (u16, String) {
    let b = "itaitestboundary";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"dir\"\r\n\r\n{}\r\n--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\nhello\r\n--{b}--\r\n",
        dir.display()
    );
    call(
        ureq::post(&format!("http://127.0.0.1:{port}/upload"))
            .set("Content-Type", &format!("multipart/form-data; boundary={b}"))
            .timeout(Duration::from_secs(10))
            .send_string(&body),
    )
}

fn fetch_file(port: u16, dir: &Path, job: &str) -> (u16, serde_json::Value) {
    let body = serde_json::json!({"url": "http://127.0.0.1:1/never", "sha256": "0".repeat(64), "dir": dir.to_string_lossy(), "name": "f.bin", "job": job});
    let (code, text) = call(ureq::post(&format!("http://127.0.0.1:{port}/fetch-file")).timeout(Duration::from_secs(10)).send_string(&body.to_string()));
    (code, serde_json::from_str(&text).unwrap())
}

#[test]
fn with_no_share_a_standalone_agents_file_endpoints_stop_at_home() {
    let d = Dirs::new("standalone");
    let port = serve(cfg("pw", "", ""));

    let (code, body) = get(port, &format!("/download?path={}", enc(&d.inside.join("in.txt"))));
    assert_eq!((code, body.as_str()), (200, "inside"));
    let (code, body) = get(port, &format!("/download?path={}", enc(&d.outside_file)));
    assert_eq!((code, json(&body)), (404, serde_json::json!({"ok": false, "error": "not a file"})));

    let (code, body) = get(port, &format!("/list?path={}", enc(&d.inside)));
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("in.txt"), "{body}");
    let (code, body) = get(port, &format!("/list?path={}", enc(&d.outside_dir)));
    assert_eq!((code, json(&body)), (403, serde_json::json!({"ok": false, "error": "forbidden"})));

    let (code, body) = upload(port, &d.inside, "up.txt");
    assert_eq!(code, 200, "{body}");
    assert_eq!(std::fs::read(d.inside.join("up.txt")).unwrap(), b"hello");
    let (code, body) = upload(port, &d.outside_dir, "it-ai-must-not-land.txt");
    assert_eq!((code, json(&body)), (400, serde_json::json!({"ok": false, "error": "target dir not found"})));
    assert!(!d.outside_dir.join("it-ai-must-not-land.txt").exists());

    let (code, v) = fetch_file(port, &d.inside, "standalone-in");
    assert_eq!((code, &v["ok"], &v["status"]), (200, &serde_json::json!(true), &serde_json::json!("fetching")), "{v}");
    let (code, v) = fetch_file(port, &d.outside_dir, "standalone-out");
    assert_eq!((code, v), (400, serde_json::json!({"ok": false, "error": "bad destination"})));

    assert!(resolve_path(&cfg("pw", "", ""), &d.outside_file.to_string_lossy()).is_none());
}

#[test]
fn with_no_share_a_relay_enrolled_agent_still_reaches_outside_home() {
    let d = Dirs::new("relay");
    let port = serve(cfg("", "", "tok-9"));
    let (code, body) = get(port, &format!("/download?path={}&dtok=tok-9", enc(&d.outside_file)));
    assert_eq!(code, 200, "{body}");
    let (code, _) = get(port, &format!("/list?path={}&dtok=tok-9", enc(&d.outside_dir)));
    assert_eq!(code, 200);
    assert!(resolve_path(&cfg("", "", "tok-9"), &d.outside_file.to_string_lossy()).is_some());
}
