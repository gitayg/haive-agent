// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// push_file as a chunked, resumable transfer (docs/CHUNKED-TRANSFER.md). On the
// same LAN the parts go straight to the agent (`/xfer-start`, `/xfer-part`);
// otherwise, or when the LAN leg fails, through the hub (`/m/xfer/...`), which
// hands each part on to the device as it arrives. A hub or agent without `/xfer`
// gets the old stage-and-pull path in `legacy`.
mod legacy;
pub mod part;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use it_ai_direct::{reply, Controller, Op};
use rmcp::model::CallToolResult;
use rmcp::ErrorData;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::approval::{text, with_note};
use crate::{err, session, urlencode, PushArgs, Srv};
use part::{Comp, Encoded, FileSource, Source};

const OPEN_TIMEOUT: Duration = Duration::from_secs(120);
const STATUS_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Compress {
    #[default]
    Auto,
    Off,
}

#[derive(Clone, Copy)]
pub struct Tuning {
    pub part_size: u64,
    pub hub_parallel: usize,
    pub lan_parallel: usize,
    /// fail after this long without a part landing or the device moving on
    pub no_progress: Duration,
    /// first wait after a 429 or a network error; doubles up to `retry_max`
    pub retry: Duration,
    pub retry_max: Duration,
    pub poll: Duration,
    pub part_timeout: Duration,
    /// once the device has every part it hashes the whole file before `done`; the
    /// no-progress limit grows by `size / verify_rate` seconds for that
    pub verify_rate: u64,
}

impl Default for Tuning {
    fn default() -> Self {
        Tuning {
            part_size: 16 << 20,
            hub_parallel: 6,
            lan_parallel: 4,
            no_progress: Duration::from_secs(180),
            retry: Duration::from_secs(1),
            retry_max: Duration::from_secs(15),
            poll: Duration::from_secs(1),
            part_timeout: Duration::from_secs(600),
            verify_rate: 50_000_000,
        }
    }
}

pub struct Job {
    pub target: String,
    pub name: String,
    /// empty = the agent's default folder
    pub dir: String,
    pub local_path: String,
    pub compress: Compress,
}

pub async fn push(srv: &Srv, a: PushArgs) -> Result<CallToolResult, ErrorData> {
    let target = srv.resolve(&a.device).await.map_err(err)?;
    let name = std::path::Path::new(&a.local_path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "push.bin".to_string());
    let dir = a.remote_dir.unwrap_or_default();
    if a.dry_run {
        return legacy::dry_run(srv, &target, &name, &dir).await;
    }
    let src = Arc::new(FileSource::open(&a.local_path).map_err(err)?);
    run(srv, Job { target, name, dir, local_path: a.local_path, compress: a.compress }, src, Tuning::default()).await
}

/// One transfer's fixed facts and shared state, handed to every part's task.
struct Xfer {
    ctl: Arc<Controller>,
    seen: Arc<session::Seen>,
    job: Job,
    size: u64,
    parts: u64,
    sha256: String,
    src: Arc<dyn Source>,
    tune: Tuning,
    comp: Comp,
    last: Mutex<Instant>,
}

impl Xfer {
    fn touch(&self) {
        *self.last.lock().unwrap() = Instant::now();
    }

    fn stale(&self, have: u64) -> bool {
        let mut limit = self.tune.no_progress;
        if have >= self.parts {
            limit += Duration::from_secs_f64(self.size as f64 / self.tune.verify_rate as f64);
        }
        self.last.lock().unwrap().elapsed() > limit
    }

    fn no_progress(&self) -> String {
        format!("no progress for {:?}", self.tune.no_progress)
    }

    fn part_len(&self, i: u64) -> usize {
        (self.size - i * self.tune.part_size).min(self.tune.part_size) as usize
    }

    fn needed(&self, skip: &BTreeSet<u64>) -> Vec<u64> {
        (0..self.parts).filter(|i| !skip.contains(i)).collect()
    }
}

/// How a step failed: `Net` is worth another route or another round, `Fatal` ends the transfer.
enum Fail {
    Net(String),
    Fatal(String),
}

pub async fn run(srv: &Srv, job: Job, src: Arc<dyn Source>, tune: Tuning) -> Result<CallToolResult, ErrorData> {
    let h = src.clone();
    let sha256 = tokio::task::spawn_blocking(move || part::sha256_of(&*h)).await.map_err(err)?.map_err(err)?;
    let size = src.len();
    let x = Arc::new(Xfer {
        ctl: srv.ctl.clone(),
        seen: srv.seen.clone(),
        size,
        parts: size.div_ceil(tune.part_size),
        sha256,
        src,
        tune,
        comp: Comp::new(job.compress == Compress::Auto),
        last: Mutex::new(Instant::now()),
        job,
    });
    let t0 = Instant::now();
    if let Some(why) = x.ctl.relay_reason(&x.job.target).await {
        return via_hub(srv, &x, None, Some(format!("LAN-direct not used ({why}), so it went through the hub; lan_check has details")), t0).await;
    }
    let id = new_id();
    match via_lan(&x, &id).await {
        Ok(st) => Ok(text(report(&x, &st, "lan", t0, None))),
        Err(Fail::Fatal(e)) => Ok(text(format!("[error] {e}"))),
        Err(Fail::Net(why)) => via_hub(srv, &x, Some(id), Some(format!("LAN-direct failed ({why}), so it finished through the hub")), t0).await,
    }
}

/// A transfer id for a LAN transfer: `xf_` + 32 lowercase hex.
fn new_id() -> String {
    use std::hash::BuildHasher;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let a = std::collections::hash_map::RandomState::new().hash_one(nanos);
    let b = std::collections::hash_map::RandomState::new().hash_one((nanos, std::process::id()));
    format!("xf_{a:016x}{b:016x}")
}

fn indices(v: &Value) -> impl Iterator<Item = u64> + '_ {
    v.as_array().into_iter().flatten().filter_map(Value::as_u64)
}

fn report(x: &Xfer, st: &Value, route: &str, t0: Instant, lan: Option<&str>) -> String {
    if st["success"] != true {
        return format!("[error] transfer failed: {}", st["error"].as_str().unwrap_or("unknown"));
    }
    let secs = t0.elapsed().as_secs_f64();
    let mbps = x.size as f64 / 1_048_576.0 / secs.max(0.001);
    let mut s = format!(
        "pushed {} bytes to {} via {route} in {secs:.1}s ({mbps:.1} MB/s){}",
        st["bytes"].as_u64().unwrap_or(x.size),
        st["path"].as_str().unwrap_or("device"),
        x.comp.summary()
    );
    if let Some(note) = lan {
        s.push_str("; ");
        s.push_str(note);
    }
    s
}

async fn read_part(x: &Arc<Xfer>, i: u64) -> Result<Encoded, String> {
    let x = x.clone();
    tokio::task::spawn_blocking(move || {
        let raw = x.src.read_at(i * x.tune.part_size, x.part_len(i)).map_err(|e| e.to_string())?;
        Ok(part::encode(raw, x.comp.on()))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Under `compress: auto`, settle compression on the first part to be sent.
async fn probe(x: &Arc<Xfer>, needed: &[u64]) -> Result<(), String> {
    let Some(&i) = needed.first().filter(|_| x.comp.undecided()) else { return Ok(()) };
    let x = x.clone();
    tokio::task::spawn_blocking(move || x.src.read_at(i * x.tune.part_size, x.part_len(i)).map(|raw| x.comp.decide(&raw)))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// Send `needed` with `parallel` tasks. The first failure stops new parts from
/// starting; parts already in flight finish.
async fn pool<F, Fut>(x: &Arc<Xfer>, needed: Vec<u64>, parallel: usize, send: F) -> Result<(), Fail>
where
    F: Fn(Arc<Xfer>, u64) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<(), Fail>> + Send + 'static,
{
    let tasks = parallel.min(needed.len());
    let queue = Arc::new(Mutex::new(VecDeque::from(needed)));
    let stop = Arc::new(AtomicBool::new(false));
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..tasks {
        let (x, queue, stop, send) = (x.clone(), queue.clone(), stop.clone(), send.clone());
        set.spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let next = queue.lock().unwrap().pop_front();
                let Some(i) = next else { break };
                if let Err(e) = send(x.clone(), i).await {
                    stop.store(true, Ordering::SeqCst);
                    return Err(e);
                }
            }
            Ok(())
        });
    }
    let mut out = Ok(());
    while let Some(r) = set.join_next().await {
        match r.unwrap_or_else(|e| Err(Fail::Fatal(e.to_string()))) {
            Err(Fail::Fatal(e)) => out = Err(Fail::Fatal(e)),
            Err(net) if out.is_ok() => out = Err(net),
            _ => {}
        }
    }
    out
}

// ---- LAN-direct ----

async fn via_lan(x: &Arc<Xfer>, id: &str) -> Result<Value, Fail> {
    let j = &x.job;
    let body = json!({"xfer": id, "name": j.name, "dir": j.dir, "size": x.size, "part_size": x.tune.part_size, "parts": x.parts, "sha256": x.sha256});
    let r = x.ctl.call_direct_only(&j.target, Op::post_json("xfer-start", body)).await.map_err(Fail::Net)?;
    let status = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or_default();
    if v["ok"] != true {
        return Err(Fail::Net(format!("xfer-start: {}", v["error"].as_str().map(String::from).unwrap_or(format!("HTTP {status}")))));
    }
    let needed = x.needed(&indices(&v["have"]).collect());
    probe(x, &needed).await.map_err(Fail::Fatal)?;
    let xid = id.to_string();
    pool(x, needed, x.tune.lan_parallel, move |x, i| lan_part(x, xid.clone(), i)).await?;
    wait_lan(x, id).await
}

async fn lan_part(x: Arc<Xfer>, id: String, i: u64) -> Result<(), Fail> {
    let e = read_part(&x, i).await.map_err(Fail::Fatal)?;
    let (enc, raw_len, wire) = (e.enc, e.raw_len, e.body.len() as u64);
    let op = Op::put_bytes("xfer-part", e.body)
        .query("xfer", id)
        .query("i", i.to_string())
        .query("sha256", e.sha256)
        .query("enc", enc)
        .timeout(x.tune.part_timeout);
    let r = x.ctl.call_direct_only(&x.job.target, op).await.map_err(Fail::Net)?;
    let status = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or_default();
    if v["ok"] != true {
        return Err(Fail::Net(format!("part {i}: {}", v["error"].as_str().map(String::from).unwrap_or(format!("HTTP {status}")))));
    }
    x.comp.sent(enc, raw_len, wire);
    x.touch();
    Ok(())
}

async fn wait_lan(x: &Arc<Xfer>, id: &str) -> Result<Value, Fail> {
    let mut mark = None;
    loop {
        let r = x.ctl.call_direct_only(&x.job.target, Op::get("xfer-status").query("xfer", id)).await.map_err(Fail::Net)?;
        let v: Value = r.json().await.unwrap_or_default();
        if v["ok"] != true {
            return Err(Fail::Net(format!("xfer-status: {}", v["error"].as_str().unwrap_or("no answer"))));
        }
        if v["done"] == true {
            return Ok(v);
        }
        let now = (v["bytes"].as_u64(), v["have_count"].as_u64());
        if mark.is_some_and(|m| m != now) {
            x.touch();
        }
        mark = Some(now);
        if x.stale(now.1.unwrap_or(0)) {
            return Err(Fail::Fatal(format!("{} (the device has {} of {} parts, transfer {id})", x.no_progress(), now.1.unwrap_or(0), x.parts)));
        }
        tokio::time::sleep(x.tune.poll).await;
    }
}

// ---- through the hub ----

enum Opened {
    Ready { id: String, skip: BTreeSet<u64>, note: Option<String> },
    Legacy,
    Net(String),
    Stop(CallToolResult),
}

async fn open(srv: &Srv, x: &Xfer, id: Option<&str>) -> Opened {
    let j = &x.job;
    let mut q = format!("target={}&name={}", urlencode(&j.target), urlencode(&j.name));
    if !j.dir.is_empty() {
        q.push_str(&format!("&dir={}", urlencode(&j.dir)));
    }
    q.push_str(&format!("&size={}&parts={}&part_size={}&sha256={}", x.size, x.parts, x.tune.part_size, x.sha256));
    if let Some(id) = id {
        q.push_str(&format!("&xfer={}", urlencode(id)));
    }
    let resp = match x.ctl.client().post(x.ctl.hub_url("xfer/open", &q)).timeout(OPEN_TIMEOUT).send().await {
        Ok(r) => r,
        Err(e) => return Opened::Net(e.without_url().to_string()),
    };
    let status = resp.status().as_u16();
    x.seen.status(status);
    if status == 404 {
        return Opened::Legacy;
    }
    if status >= 500 {
        return Opened::Net(format!("open: HTTP {status}"));
    }
    let r = match reply::read(resp).await {
        Ok(r) => r,
        Err(e) => return Opened::Net(e),
    };
    let (v, note) = match srv.settled(r).await {
        Ok(v) => v,
        Err(done) => return Opened::Stop(done),
    };
    if v["ok"] == true {
        let skip = indices(&v["have"]).chain(indices(&v["held"])).collect();
        return Opened::Ready { id: v["xfer"].as_str().unwrap_or("").to_string(), skip, note };
    }
    if v["legacy"] == true {
        return Opened::Legacy;
    }
    let e = match &v {
        Value::String(s) => format!("the hub did not open the transfer ({})", s.trim()),
        _ => v["error"].as_str().unwrap_or("open failed").to_string(),
    };
    Opened::Stop(text(with_note(note, format!("[error] {e}"))))
}

/// Open (or re-open, with the transfer's id), upload what neither the device nor
/// the hub has, wait for the device; after a network error, back off and go round again.
async fn via_hub(srv: &Srv, x: &Arc<Xfer>, mut id: Option<String>, lan: Option<String>, t0: Instant) -> Result<CallToolResult, ErrorData> {
    let mut note = None;
    let mut wait = x.tune.retry;
    loop {
        let why = match open(srv, x, id.as_deref()).await {
            Opened::Legacy => return legacy::push(srv, &x.job.target, &x.job.name, &x.job.dir, &x.job.local_path).await,
            Opened::Stop(r) => return Ok(r),
            Opened::Net(e) => e,
            Opened::Ready { id: got, skip, note: n } => {
                note = note.or(n);
                id = Some(got.clone());
                let needed = x.needed(&skip);
                if let Err(e) = probe(x, &needed).await {
                    return Ok(text(with_note(note, format!("[error] {e}"))));
                }
                let xid = got.clone();
                match pool(x, needed, x.tune.hub_parallel, move |x, i| hub_part(x, xid.clone(), i)).await {
                    Err(Fail::Fatal(e)) => return Ok(text(with_note(note, format!("[error] {e}")))),
                    Err(Fail::Net(e)) => e,
                    Ok(()) => match wait_hub(x, &got).await {
                        Ok(st) => return Ok(text(with_note(note, report(x, &st, "hub", t0, lan.as_deref())))),
                        Err(Fail::Fatal(e)) => return Ok(text(with_note(note, format!("[error] {e}")))),
                        Err(Fail::Net(e)) => e,
                    },
                }
            }
        };
        if x.stale(0) {
            return Ok(text(with_note(note, format!("[error] {} ({why})", x.no_progress()))));
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(x.tune.retry_max);
    }
}

async fn hub_part(x: Arc<Xfer>, id: String, i: u64) -> Result<(), Fail> {
    let e = read_part(&x, i).await.map_err(Fail::Fatal)?;
    let (enc, raw_len, wire) = (e.enc, e.raw_len, e.body.len() as u64);
    let url = x.ctl.hub_url(&format!("xfer/{id}/part/{i}"), &format!("sha256={}&enc={enc}", e.sha256));
    let rb = x
        .ctl
        .client()
        .put(url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(e.body)
        .timeout(x.tune.part_timeout);
    let mut wait = x.tune.retry;
    loop {
        let r = rb.try_clone().expect("a byte body clones").send().await.map_err(|e| Fail::Net(e.without_url().to_string()))?;
        let status = r.status().as_u16();
        x.seen.status(status);
        if status == 429 {
            if x.stale(0) {
                return Err(Fail::Fatal(format!("{} (the hub kept answering 429 to part {i})", x.no_progress())));
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(x.tune.retry_max);
            continue;
        }
        if status >= 500 {
            return Err(Fail::Net(format!("part {i}: HTTP {status}")));
        }
        let v: Value = r.json().await.unwrap_or_default();
        if (200..300).contains(&status) && v["ok"] == true {
            x.comp.sent(enc, raw_len, wire);
            x.touch();
            return Ok(());
        }
        return Err(Fail::Fatal(format!("the hub refused part {i}: {}", v["error"].as_str().map(String::from).unwrap_or(format!("HTTP {status}")))));
    }
}

/// Poll `/m/xfer/<id>/status` until the device is done. `Net` = the device lost
/// the transfer, so open it again.
async fn wait_hub(x: &Arc<Xfer>, id: &str) -> Result<Value, Fail> {
    let url = x.ctl.hub_url(&format!("xfer/{id}/status"), "");
    let mut mark = None;
    let mut have = 0;
    loop {
        if let Ok(r) = x.ctl.client().get(&url).timeout(STATUS_TIMEOUT).send().await {
            x.seen.status(r.status().as_u16());
            let v: Value = r.json().await.unwrap_or_default();
            if v["ok"] == false {
                return Err(Fail::Fatal(v["error"].as_str().unwrap_or("the hub lost the transfer").to_string()));
            }
            let d = &v["device"];
            if d["done"] == true {
                return Ok(d.clone());
            }
            if d["error"] == "unknown transfer" {
                return Err(Fail::Net("the device lost the transfer".to_string()));
            }
            let now = (d["bytes"].as_u64(), d["have_count"].as_u64(), v["acked_count"].as_u64());
            if mark.is_some_and(|m| m != now) {
                x.touch();
            }
            mark = Some(now);
            have = now.1.unwrap_or(have);
        }
        if x.stale(have) {
            return Err(Fail::Fatal(format!("{} (the device has {have} of {} parts, transfer {id})", x.no_progress(), x.parts)));
        }
        tokio::time::sleep(x.tune.poll).await;
    }
}
