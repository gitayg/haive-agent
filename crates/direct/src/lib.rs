// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! LAN-direct hybrid transport, shared by every controller (`itai`, `it-ai-mcp`).
//!
//! Every controller→agent operation used to round-trip through the cloud hub even
//! when the two machines shared a switch. `Controller::call_device` tries the
//! agent's LAN address first and falls back to the hub's `/m/<action>` proxy when
//! that does not work out. The choice is made once per device and cached, so a
//! caller that fires hundreds of small requests (`type_text` sends two per
//! character) pays for the probe once.
//!
//! This is a transport-level shortcut, not a per-feature one: `call_device` takes
//! any `Op`, so once a device is on the direct route every endpoint it describes
//! rides the direct connection.
//!
//! Security model, unchanged by the shortcut: the direct leg validates the
//! agent's hub-signed leaf certificate against the hub CA (fetched once from
//! `/m/ca`), and authorizes with the per-device token the hub hands out at
//! `/m/direct`. The agent applies exactly the same `privileged_path` token gate to
//! a LAN request as to a relayed one.

use std::time::{Duration, Instant};

use serde::Deserialize;

pub mod agents_cache;
pub mod e2e;
pub mod gov;
pub mod hc1;
pub mod lancheck;
pub mod netcheck;
pub mod op;
pub mod reply;
pub mod route;
pub mod share;
#[cfg(any(test, feature = "test-hub"))]
pub mod testhub;

pub use op::{Body, Method, Op, TargetIn};
use op::{encode_query, urlencode};
use agents_cache::AgentsCache;
use reply::{Reply, Settled, Wait};
use route::{Route, RouteCache};

/// TCP+TLS budget for reaching an agent on the LAN. A same-subnet handshake is a
/// few milliseconds; anything slower is not the LAN path we are looking for, and
/// waiting longer would just delay the relay fallback the caller actually needs.
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);

/// Whole-request budget for the reachability probe (see `probe`). Bounded
/// separately from the connect timeout so a host that completes the handshake and
/// then stalls cannot hold the caller either.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Makes aws-lc-rs the process-wide rustls provider, so every reqwest client offers the
/// hybrid post-quantum group X25519MLKEM768 first (in a FIPS build, the FIPS provider:
/// `it_ai_crypto::tls`). reqwest is built without a provider of its own and panics
/// ("No provider set") on a client built before this runs.
pub fn install_crypto_provider() {
    it_ai_crypto::tls::install_default();
}

/// The LAN-direct client (`Controller::ca_client`) before `build`: trusts the hub's ECDSA CA
/// (`/m/ca`) and, when the hub has one, its ML-DSA-65 CA (`/m/ca-mldsa`), offering ALPN
/// `itai-pq/1` + `http/1.1` only in that case (`it_ai_crypto::tls::lan_client_config`).
pub fn lan_client_builder(ca: &[u8], ca_mldsa: Option<&[u8]>) -> Option<reqwest::ClientBuilder> {
    let cfg = it_ai_crypto::tls::lan_client_config(ca, ca_mldsa)?;
    Some(reqwest::Client::builder().use_preconfigured_tls(cfg).connect_timeout(DIRECT_CONNECT_TIMEOUT))
}

#[derive(Deserialize, Clone)]
pub struct AgentInfo {
    pub name: String,
    pub ip: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub scheme: String,
    /// E2E1 (e2e.rs): the device's ML-DSA-65 key and the hub's binding of it, hex.
    #[serde(default)]
    pub e2e_key: Option<String>,
    #[serde(default)]
    pub e2e_binding: Option<String>,
    /// Strict governance (gov.rs): the device enforces a strict policy itself.
    #[serde(default)]
    pub gov_strict: Option<bool>,
}

impl AgentInfo {
    /// The proxy target the hub understands: `relay://id` for relay devices,
    /// else `scheme://ip:port`.
    pub fn target(&self) -> String {
        if self.scheme == "relay" {
            format!("relay://{}", self.ip)
        } else {
            format!("{}://{}:{}", self.scheme, self.ip, self.port)
        }
    }
}

pub struct Controller {
    hub: String,
    mtok: String,
    owner: String,
    /// Talks to the hub. Carries whatever roots the binary configured (system
    /// roots, or an explicit `HAIVE_CAFILE`).
    client: reqwest::Client,
    /// Optional agent password, applied to the direct leg only — the relay leg is
    /// authorized by `mtok` instead.
    password: Option<String>,
    ca_client: tokio::sync::OnceCell<reqwest::Client>,
    routes: RouteCache,
    agents: AgentsCache,
    /// Who this controller acts as, sent to a device on the LAN-direct leg as
    /// `X-IT-AI-Actor` for its monitor mode (the relay leg gets it from the hub).
    actor: String,
    /// End to end through the hub when there is no LAN route (e2e.rs).
    e2e: e2e::E2e,
    /// The hub's ML-DSA-65 key (`/m/pq`), which signs device-key bindings.
    hub_key: tokio::sync::OnceCell<Option<Vec<u8>>>,
    /// How long to wait for an approver under strict governance (gov.rs); 0 by default.
    gov_wait: Duration,
}

impl Controller {
    pub fn new(hub: String, mtok: String, owner: String, client: reqwest::Client) -> Self {
        Self {
            hub,
            mtok,
            owner,
            client,
            password: None,
            ca_client: tokio::sync::OnceCell::new(),
            routes: RouteCache::default(),
            agents: AgentsCache::default(),
            actor: String::new(),
            e2e: e2e::E2e::default(),
            hub_key: tokio::sync::OnceCell::new(),
            gov_wait: Duration::ZERO,
        }
    }

    /// How long `call_device` waits for an approver's decision when a strict device holds a
    /// request for one (gov.rs).
    pub fn with_gov_wait(mut self, wait: Duration) -> Self {
        self.gov_wait = wait;
        self
    }

    /// Replace the E2E1 settings (tests; a caller with its own key directory).
    pub fn with_e2e(mut self, e: e2e::E2e) -> Self {
        self.e2e = e;
        self
    }

    /// The hub's ML-DSA-65 key from `/m/pq`. Over HC1 the answer comes from the hub whose key
    /// the channel pinned; otherwise from the hub TLS vouched for. A failure is not cached.
    async fn hub_key(&self) -> Option<Vec<u8>> {
        self.hub_key
            .get_or_try_init(|| async {
                let v: serde_json::Value = self.client.get(format!("{}/m/pq", self.hub.trim_end_matches('/'))).send().await.map_err(|_| ())?.json().await.map_err(|_| ())?;
                Ok::<_, ()>(v.get("key").and_then(|k| k.as_str()).and_then(it_ai_hc1::wire::unhex))
            })
            .await
            .ok()
            .and_then(|k| k.clone())
    }

    /// Whether `target` enforces strict governance (it refuses the relay), from a fresh device
    /// list: for the operations that would otherwise go through a hub route.
    pub async fn enforces_strict(&self, target: &str) -> bool {
        if self.agents.get(Instant::now()).is_none() {
            if let Ok(all) = self.agents().await {
                self.agents.put(Instant::now(), all);
            }
        }
        self.device_strict(target)
    }

    /// Whether the device behind `target` said it enforces a strict policy (gov.rs), from the
    /// cached device list.
    pub fn device_strict(&self, target: &str) -> bool {
        self.agents.get(Instant::now()).and_then(|a| a.into_iter().find(|a| a.target() == target)).and_then(|a| a.gov_strict).unwrap_or(false)
    }

    /// The name of the device behind `target`, as the list just read has it.
    pub fn device_name(&self, target: &str) -> Option<String> {
        self.agents.get(Instant::now())?.into_iter().find(|a| a.target() == target).map(|a| a.name).filter(|n| !n.is_empty())
    }

    /// The hub's ML-DSA-65 key, as `/m/pq` gives it (None: an older hub, or unreachable).
    pub async fn hub_mldsa_key(&self) -> Option<Vec<u8>> {
        self.hub_key().await
    }

    /// The ML-DSA-65 key of the device behind `target`, as E2E1 trusts it (the hub's binding,
    /// then the key pinned in known-devices.json). It signs the device's approval requests and
    /// audit records.
    pub async fn device_key(&self, target: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.e2e_device(target).await?.map(|d| d.key))
    }

    /// The device behind `target` as E2E1 trusts it, or None when it has no E2E1 (or the hub
    /// has none). Err: a security refusal (a changed device key, a bad binding).
    async fn e2e_device(&self, target: &str) -> Result<Option<e2e::Device>, String> {
        if self.e2e.mode == e2e::Mode::Off {
            return Ok(None);
        }
        let Some(relay_id) = target.strip_prefix("relay://") else { return Ok(None) };
        let info = match self.agents.get(Instant::now()).and_then(|a| a.into_iter().find(|a| a.target() == target)) {
            Some(i) => Some(i),
            None => {
                let all = self.agents().await.unwrap_or_default();
                self.agents.put(Instant::now(), all.clone());
                all.into_iter().find(|a| a.target() == target)
            }
        };
        let Some(info) = info else { return Ok(None) };
        if info.e2e_key.is_none() {
            return Ok(None);
        }
        let hub_key = self.hub_key().await;
        self.e2e.trust(relay_id, info.e2e_key.as_deref(), info.e2e_binding.as_deref(), hub_key.as_deref())
    }

    /// `target`'s end-to-end channel, for `call_sealed`.
    pub async fn sealed_device(&self, target: &str) -> Result<e2e::Device, String> {
        self.e2e_device(target).await?.ok_or_else(|| format!("{target} has no end-to-end channel (agent 3.28.0+ on a hub 3.47.0+, and HIVE_E2E not off)"))
    }

    /// `op` end to end and no other way, with no capability: for what the device authorizes
    /// itself, by a secret in the sealed request (`/socks/up` and `/socks/down`).
    pub async fn call_sealed(&self, target: &str, dev: &e2e::Device, op: &Op) -> Result<reqwest::Response, e2e::Failed> {
        self.e2e.call(self, target, dev, op, "", None).await
    }

    /// The name a device's monitor screen shows for this controller's direct calls.
    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = actor.into().chars().filter(|c| !c.is_control()).take(80).collect();
        self
    }

    pub fn actor(&self) -> &str {
        &self.actor
    }

    pub fn with_password(mut self, password: Option<String>) -> Self {
        self.password = password.filter(|p| !p.is_empty());
        self
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Build a hub `/m` URL: `{hub}/m/{action}?mtok=…&owner=…[&extra]`. With no token
    /// (HIVE_MCP_TOKEN unset) `mtok` is left out, so a token sent as
    /// `Authorization: Bearer` (hub 3.43.2+; e.g. one a proxy adds) is the one used:
    /// the hub ignores the header when the URL names an `mtok`, even an empty one.
    pub fn hub_url(&self, action: &str, extra: &str) -> String {
        let base = self.hub.trim_end_matches('/');
        let mut u = if self.mtok.is_empty() {
            format!("{base}/m/{action}?owner={}", urlencode(&self.owner))
        } else {
            format!("{base}/m/{action}?mtok={}&owner={}", urlencode(&self.mtok), urlencode(&self.owner))
        };
        if !extra.is_empty() {
            u.push('&');
            u.push_str(extra);
        }
        u
    }

    pub async fn agents(&self) -> Result<Vec<AgentInfo>, String> {
        let v: serde_json::Value = self
            .client
            .get(self.hub_url("agents", ""))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        Ok(serde_json::from_value(v["agents"].clone()).unwrap_or_default())
    }

    /// Resolve a device name (exact, then substring) to its hub proxy target,
    /// from the device list fetched in the last `agents_cache::TTL` when it
    /// matches exactly one device, else from a fresh one.
    pub async fn resolve(&self, name: &str) -> Result<String, String> {
        if let Some(target) = self.agents.get(Instant::now()).and_then(|a| self.pick(&a, name).ok()) {
            return Ok(target);
        }
        let agents = self.agents().await?;
        self.agents.put(Instant::now(), agents.clone());
        self.pick(&agents, name)
    }

    fn pick(&self, agents: &[AgentInfo], name: &str) -> Result<String, String> {
        let exact: Vec<&AgentInfo> =
            agents.iter().filter(|a| a.name.eq_ignore_ascii_case(name) || a.ip == name.strip_prefix("relay://").unwrap_or(name)).collect();
        let m: Vec<&AgentInfo> = if exact.is_empty() {
            agents.iter().filter(|a| a.name.to_lowercase().contains(&name.to_lowercase())).collect()
        } else {
            exact
        };
        match m.len() {
            0 if agents.is_empty() => Err(format!(
                "no devices visible for this owner ('{}'). Check HIVE_OWNER matches how the device was enrolled (--owner …), or unset it to see all.",
                self.owner
            )),
            0 => Err(format!(
                "no device matching '{name}'. Visible devices: {}",
                agents.iter().map(|a| a.name.clone()).collect::<Vec<_>>().join(", ")
            )),
            1 => Ok(m[0].target()),
            _ => Err(format!("ambiguous device: {}", m.iter().map(|a| a.name.clone()).collect::<Vec<_>>().join(", "))),
        }
    }

    /// Run `op` against `target`, over the LAN when that works and through the hub
    /// relay otherwise.
    ///
    /// The fallback is unconditional by design: a direct attempt that fails for
    /// any reason — no LAN IP known, connect refused, TLS rejected, timeout, or a
    /// token the agent no longer accepts — must not reach the caller as an error
    /// while the relay is still there to try. A direct attempt that *succeeds* at
    /// the transport level and comes back 404 or 500 is not a failed attempt: that
    /// is the agent's own answer, the relay would return the same, and it is
    /// passed through untouched.
    ///
    /// Caveat worth knowing at the call site: a transport failure that happens
    /// after the request was already on the wire cannot be distinguished from one
    /// that happened before, so a non-idempotent op (`/exec`, `/input`, `/upload`)
    /// could in principle run twice — once on the agent that received it and lost
    /// the response, once again over the relay. The window is small because the
    /// route was proved live by a probe or a recent success, but it is real.
    /// Ask the hub to authorize one operation on one device, and return the token
    /// that proves it. The hub runs `may_control`, the command deny-list, the
    /// access record and the audit entry before signing, so this call is where a
    /// direct request picks up every control the proxy would have applied.
    ///
    /// `Ok(None)` means the hub refused to say — it was unreachable, or answered
    /// something unparseable. That is a transport failure and the caller may
    /// relay. `Err` means the hub answered and said NO; that is a decision, and
    /// it must reach the operator unchanged.
    async fn mint_capability(&self, target: &str, op: &str, arg: &str) -> Result<Option<String>, String> {
        let url = self.hub_url("capability", "");
        // A device that enforces strict governance applies the deny-list and tiers itself, and
        // the capability binds only the argument's SHA-256: the hub is sent that, never the
        // command line (hub 3.48.0+).
        let body = if self.device_strict(target) {
            serde_json::json!({ "target": target, "op": op, "arg_sha256": it_ai_crypto::sha256_hex(arg.as_bytes()) })
        } else {
            serde_json::json!({ "target": target, "op": op, "arg": arg })
        };
        let r = match self.client.post(url).json(&body).send().await {
            Ok(r) => r,
            Err(_) => return Ok(None),
        };
        let v: serde_json::Value = match r.json().await {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        // A privileged op answers `{ok:true, cap:null, route:"relay"}`: no grant,
        // because one is good for 60 s and a human takes longer. `None` sends the
        // call over the relay, where the hub files the approval request.
        if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
            return Ok(v.get("cap").and_then(|x| x.as_str()).map(String::from));
        }
        let error = v.get("error").and_then(|x| x.as_str()).unwrap_or("the hub refused this operation");
        if v.get("tier").and_then(|x| x.as_str()) == Some("blocked") {
            return Err(reply::refused_text(error, true));
        }
        Err(error.to_string())
    }

    pub async fn call_device(&self, target: &str, op: Op) -> Result<reqwest::Response, String> {
        let route = if op.sealed { Route::Relay } else { self.route(target).await };
        if let Route::Direct { base, dtok } = route {
            // Minted per call, and before the request is built, because the token
            // is bound to this device, this endpoint and this exact argument — one
            // grant cannot cover two commands. A streaming op is the one case where
            // the grant covers a whole session rather than a request, simply
            // because the session IS one request: `/stream` and `/camstream` open
            // once and never return.
            //
            // A refusal ends the call here. Falling back to the relay after a deny
            // would silently re-ask the same question of the same hub and get the
            // same answer, and if it ever did not, a deny would have become a
            // retry loop around the authorization decision.
            //
            // An op with no capability defined, or a hub that could not be asked,
            // takes the relay: the agent would refuse it on the LAN anyway, and
            // the relay is where the hub applies the checks itself.
            let cap = match it_ai_cap::op_for(&op.path, op.json_body()) {
                Some((name, arg)) => self.mint_capability(target, name, &arg).await?,
                None => None,
            };
            if let (Some(cap), Some(c)) = (cap, self.ca_client().await) {
                match self.send_direct(c, &base, &dtok, &op, &cap).await {
                    // 401/403 means the hub handed us a token this agent does not
                    // accept (rotated enrollment, or a different device answering
                    // on a recycled DHCP lease). Drop the route and relay instead.
                    Ok(r) if r.status() == 401 || r.status() == 403 => {
                        self.routes.demote_because(target, format!("the agent refused a LAN-direct call (HTTP {})", r.status().as_u16()))
                    }
                    Ok(r) => return Ok(r),
                    Err(e) => self.routes.demote_because(target, format!("a LAN-direct call failed: {}", lancheck::describe(&e.without_url()).1)),
                }
            }
        }
        // No LAN route: end to end through the hub (e2e.rs), for an op the hub grants a
        // capability for. A privileged op that needs a human (no capability) takes the relay,
        // where the hub files the approval, as on the LAN.
        match self.e2e_device(target).await {
            Ok(Some(dev)) => {
                // Read now, while the device list is fresh: a device that enforces strict
                // governance refuses the relay, so a failure here must not go there either
                // (it would also carry the command to the hub in the clear).
                let strict = self.device_strict(target);
                let cap = match it_ai_cap::op_for(&op.path, op.json_body()) {
                    Some((name, arg)) => self.mint_capability(target, name, &arg).await?,
                    None => None,
                };
                if let Some(cap) = cap {
                    // Strict governance: a request an approver has been asked about goes with
                    // the decision once there is one (gov.rs).
                    let key = gov::request_key(target, &op);
                    let grant = match gov::remembered(&key) {
                        Some(req) => Some(self.gov_grant(&key, &req).await?),
                        None => None,
                    };
                    match self.e2e.call(self, target, &dev, &op, &cap, grant.as_deref()).await {
                        Ok(r) if r.status() == 428 => return self.gov_held(target, &dev, &op, &key, r).await,
                        Ok(r) => {
                            if grant.is_some() {
                                gov::forget(&key);
                            }
                            return Ok(r);
                        }
                        Err(e2e::Failed::Refused(e)) => return Err(e),
                        // A device that enforces strict governance refuses the relay anyway.
                        Err(e2e::Failed::NotSent(e) | e2e::Failed::Unknown(e)) if self.e2e.mode == e2e::Mode::Require || strict || op.sealed => return Err(e),
                        Err(_) => {}
                    }
                } else if strict && it_ai_cap::op_for(&op.path, op.json_body()).is_some() {
                    return Err(format!("{target} enforces strict governance and takes /{} only end to end, but the hub granted no capability for it", op.path));
                } else if self.e2e.mode == e2e::Mode::Require && it_ai_cap::op_for(&op.path, op.json_body()).is_none() {
                    return Err(format!("HIVE_E2E=require: /{} has no end-to-end form; it would go through the hub in the clear", op.path));
                }
            }
            Ok(None) if self.e2e.mode == e2e::Mode::Require => return Err(format!("HIVE_E2E=require: {target} has no end-to-end channel (agent 3.28.0+ on a hub 3.47.0+)")),
            Ok(None) => {}
            Err(e) => return Err(e),
        }
        if op.private {
            return Err(format!("{target} has no end-to-end channel or LAN-direct route for /{}, and it is not sent through the hub in the clear", op.path));
        }
        self.send_relay(target, &op).await
    }

    async fn route(&self, target: &str) -> Route {
        if let Some(r) = self.routes.get(target) {
            return r;
        }
        self.probe(target).await.0
    }

    /// Probe `target` afresh (ignoring the cached route), cache the result, and say what
    /// happened at each step and address.
    pub async fn lan_check(&self, target: &str) -> lancheck::LanCheck {
        self.probe(target).await.1
    }

    /// Why `target`'s calls take the hub, when the last probe or direct call said so.
    /// None when it goes LAN-direct or was never probed.
    pub async fn relay_reason(&self, target: &str) -> Option<String> {
        match self.route(target).await {
            Route::Direct { .. } => None,
            Route::Relay => Some(self.routes.why(target).unwrap_or_else(|| "no LAN-direct route was found".into())),
        }
    }

    /// Decide a device's transport by actually talking to it, and cache it.
    ///
    /// The probe is a real privileged request (`/file-status` with a job id that
    /// does not exist) rather than a bare TCP connect, because reachability alone
    /// proves too little: this one call establishes that the address answers, that
    /// its certificate chains to the hub CA, and that it accepts our token — the
    /// three things the real op needs. It is a pure read with no side effect, and
    /// an unknown job is an ordinary 200 on the agent, so a successful status is
    /// an unambiguous yes. Each step leaves a line in the `LanCheck`, and the first
    /// failure is kept as the reason the route is the hub (`relay_reason`).
    async fn probe(&self, target: &str) -> (Route, lancheck::LanCheck) {
        let mut c = lancheck::LanCheck::default();
        let r = self.probe_steps(target, &mut c).await;
        if let Route::Direct { base, .. } = &r {
            c.direct = Some(base.clone());
            c.reason = None;
            c.hint = None;
        }
        self.routes.put(target, r.clone());
        self.routes.set_why(target, c.reason.clone());
        (r, c)
    }

    async fn probe_steps(&self, target: &str, c: &mut lancheck::LanCheck) -> Route {
        use lancheck::{describe, local_addr_for, same_24, Kind};
        let (ips, port, dtok) = match self.direct_info(target).await {
            Ok(v) => v,
            Err(e) => {
                c.fail(e);
                return Route::Relay;
            }
        };
        c.steps.push(format!("✓ the hub lists {} on port {port}", ips.join(", ")));
        let client = match self.ca_client().await {
            Some(cl) => cl,
            None => {
                c.fail("could not load the hub's CA certificate, which the LAN connection is checked against");
                return Route::Relay;
            }
        };
        // `/file-status` is privileged, so the probe needs a capability like any
        // other direct call — one `download` grant covers the whole probe, since
        // every address tried is the same device and the same empty argument. No
        // capability means no direct route: the agent would refuse each attempt.
        let (op, arg) = it_ai_cap::op_for("file-status", None).expect("file-status has a capability op");
        let cap = match self.mint_capability(target, op, &arg).await {
            Ok(Some(cap)) => cap,
            Ok(None) => {
                c.fail("the hub granted no LAN-direct capability for this device (its policy keeps calls on the hub)");
                return Route::Relay;
            }
            Err(e) => {
                c.fail(format!("could not get a LAN-direct capability from the hub: {e}"));
                return Route::Relay;
            }
        };
        let mut kinds = Vec::new();
        let mut off_subnet = false;
        let mut fails = Vec::new();
        for ip in ips {
            let base = format!("https://{ip}:{port}");
            let from = local_addr_for(&ip, port);
            let via = match from {
                Some(a) if same_24(&a, &ip) => format!(" from {a}"),
                Some(a) => {
                    off_subnet = true;
                    format!(" from {a}, another subnet")
                }
                None => " (this computer has no route to it)".into(),
            };
            let url = format!("{base}/file-status?job=__probe__&dtok={}", urlencode(&dtok));
            let mut rb = client.get(url).timeout(PROBE_TIMEOUT).header(it_ai_cap::HEADER, &cap);
            if let Some(p) = &self.password {
                rb = rb.basic_auth("admin", Some(p));
            }
            let t = Instant::now();
            let ms = || t.elapsed().as_millis();
            match rb.send().await {
                Ok(r) if r.status().is_success() => {
                    c.steps.push(format!("✓ {ip}:{port}{via}: the agent answered in {} ms", ms()));
                    return Route::Direct { base, dtok };
                }
                Ok(r) => {
                    kinds.push(Kind::Http);
                    let w = format!("{ip}:{port}: the agent refused (HTTP {})", r.status().as_u16());
                    c.steps.push(format!("✗ {w}{via}, {} ms", ms()));
                    fails.push(w);
                }
                Err(e) => {
                    let (k, d) = describe(&e.without_url());
                    kinds.push(k);
                    let w = format!("{ip}:{port}: {d}");
                    c.steps.push(format!("✗ {w}{via}, {} ms", ms()));
                    fails.push(w);
                }
            }
        }
        c.reason = Some(fails.join("; "));
        c.hint = lancheck::hint(&kinds, off_subnet);
        Route::Relay
    }

    /// Ask the hub for a device's LAN IPs, its direct port, and its per-device
    /// token. An error (why the hub could not say) routes to the relay.
    async fn direct_info(&self, target: &str) -> Result<(Vec<String>, u16, String), String> {
        let url = self.hub_url("direct", &format!("target={}", urlencode(target)));
        let r = self.client.get(url).send().await.map_err(|e| format!("could not ask the hub for the device's LAN addresses: {}", e.without_url()))?;
        if !r.status().is_success() {
            return Err(format!("the hub refused to give LAN-direct details (HTTP {})", r.status().as_u16()));
        }
        let v: serde_json::Value = r.json().await.map_err(|e| format!("the hub's LAN-direct answer was unreadable: {e}"))?;
        let ips: Vec<String> = v
            .get("ips")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        if ips.is_empty() {
            return Err("the hub knows no LAN IPv4 address for this device".into());
        }
        let port = v.get("port").and_then(|p| p.as_u64()).unwrap_or(8765) as u16;
        let token = v
            .get("token")
            .and_then(|t| t.as_str())
            .filter(|t| !t.is_empty())
            .ok_or("the hub has no LAN-direct token for this device")?
            .to_string();
        Ok((ips, port, token))
    }

    /// A client that trusts the hub CA, built once from `/m/ca`. Separate from
    /// `self.client` because only this one may accept the hub's private CA, and
    /// because it carries the short connect timeout that keeps a dead LAN address
    /// from delaying the relay fallback.
    ///
    /// `get_or_try_init`, not `get_or_init`: a failure must not be cached. The CA
    /// fetch is a network call, and a hub blip during the first device call would
    /// otherwise disable the direct route for the whole life of the process.
    ///
    /// From hub 3.43.0 there is a second, ML-DSA-65 CA at `/m/ca-mldsa` (404 before): the client
    /// trusts both and offers ALPN `itai-pq/1`, which a 3.24+ agent holding an ML-DSA-65 chain
    /// answers with it (docs/PQ-SIGNATURES.md part 3). Older agents keep serving ECDSA. Any
    /// non-success answer there means ECDSA only, without the signal; a network error is retried.
    async fn ca_client(&self) -> Option<&reqwest::Client> {
        self.ca_client
            .get_or_try_init(|| async {
                let pem = self.client.get(self.hub_url("ca", "")).send().await.map_err(|_| ())?.bytes().await.map_err(|_| ())?;
                let r = self.client.get(self.hub_url("ca-mldsa", "")).send().await.map_err(|_| ())?;
                let pq = match r.status().is_success() {
                    true => Some(r.bytes().await.map_err(|_| ())?),
                    false => None,
                };
                lan_client_builder(&pem, pq.as_deref()).ok_or(())?.build().map_err(|_| ())
            })
            .await
            .ok()
    }

    async fn send_direct(
        &self,
        client: &reqwest::Client,
        base: &str,
        dtok: &str,
        op: &Op,
        cap: &str,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let mut q = op.query.clone();
        q.push(("dtok".to_string(), dtok.to_string()));
        let url = format!("{base}/{}?{}", op.path, encode_query(&q));
        let mut rb = match op.method {
            Method::Get => client.get(url),
            Method::Post => client.post(url),
            Method::Put => client.put(url),
        };
        // The capability rides a header, not the query string: the agent's
        // `authorized` gate reads `dtok` out of the URL, and a URL is the part of
        // a request most likely to end up in a log on the way past.
        rb = rb.header(it_ai_cap::HEADER, cap);
        if !self.actor.is_empty() {
            rb = rb.header(it_ai_cap::ACTOR_HEADER, it_ai_cap::actor_encode(&self.actor));
        }
        if let Some(p) = &self.password {
            rb = rb.basic_auth("admin", Some(p));
        }
        attach_body(rb.timeout(op.timeout), &op.body, None).send().await
    }

    /// Whether `target`'s calls go LAN-direct now (probing it if not known yet).
    pub async fn is_direct(&self, target: &str) -> bool {
        matches!(self.route(target).await, Route::Direct { .. })
    }

    /// Run `op` over the LAN only: no relay fallback. For a call whose relay
    /// equivalent is a different request (a chunked transfer's parts), so the
    /// caller decides what a failure means. Errors when the device has no direct
    /// route, the hub grants no capability, or the direct attempt fails; a failed
    /// attempt demotes the route, as `call_device` does.
    pub async fn call_direct_only(&self, target: &str, op: Op) -> Result<reqwest::Response, String> {
        let (base, dtok) = match self.route(target).await {
            Route::Direct { base, dtok } => (base, dtok),
            Route::Relay => return Err("no LAN-direct route to this device".to_string()),
        };
        let (name, arg) = it_ai_cap::op_for(&op.path, op.json_body()).ok_or_else(|| format!("no capability is defined for /{}", op.path))?;
        let cap = self.mint_capability(target, name, &arg).await?.ok_or("the hub granted no LAN-direct capability")?;
        let c = self.ca_client().await.ok_or("the hub CA is unavailable")?;
        match self.send_direct(c, &base, &dtok, &op, &cap).await {
            Ok(r) if r.status() == 401 || r.status() == 403 => {
                let w = format!("the agent refused the LAN-direct call (HTTP {})", r.status().as_u16());
                self.routes.demote_because(target, w.clone());
                Err(w)
            }
            Ok(r) => Ok(r),
            Err(e) => {
                let w = lancheck::describe(&e.without_url()).1;
                self.routes.demote_because(target, format!("a LAN-direct call failed: {w}"));
                Err(w)
            }
        }
    }

    /// Tests: route `target` directly to `base` (plain http) without a probe.
    #[cfg(any(test, feature = "test-hub"))]
    pub fn pin_direct(&self, target: &str, base: &str, dtok: &str) {
        let _ = self.ca_client.set(reqwest::Client::new());
        self.routes.set_why(target, None);
        self.routes.put(target, Route::Direct { base: base.to_string(), dtok: dtok.to_string() });
    }

    /// Run `op` through the hub relay only, never LAN-direct.
    pub async fn call_relay(&self, target: &str, op: Op) -> Result<reqwest::Response, String> {
        self.send_relay(target, &op).await
    }

    /// Ask the hub what `op` would do — its tier, devices and command — without
    /// running it. Always over the relay: the LAN-direct leg has no gate to ask.
    pub async fn dry_run(&self, target: &str, op: Op) -> Result<reqwest::Response, String> {
        self.send_relay(target, &op.query("dry_run", "1")).await
    }

    /// Send a hub request and classify the answer. The error carries no URL.
    pub async fn hub_send(&self, rb: reqwest::RequestBuilder) -> Result<Reply, String> {
        let r = rb.send().await.map_err(|e| e.without_url().to_string())?;
        reply::read(r).await
    }

    /// `GET /m/approval?id=`: one of this owner's approvals.
    /// Take back this caller's own pending approval request (hub 3.57.0): only the token that
    /// asked may, and only while nobody has decided it.
    pub async fn withdraw_approval(&self, id: &str, reason: &str) -> Result<serde_json::Value, String> {
        let url = self.hub_url("approval/withdraw", &format!("id={}&reason={}", urlencode(id), urlencode(reason)));
        let r = self.client.post(url).timeout(Duration::from_secs(10)).send().await.map_err(|e| e.without_url().to_string())?;
        let status = r.status();
        let text = r.text().await.map_err(|e| e.without_url().to_string())?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|_| match status.as_u16() {
            404 | 405 => "this hub cannot withdraw approvals (needs hub 3.57.0)".to_string(),
            _ => format!("hub returned HTTP {status}: {}", text.chars().take(200).collect::<String>()),
        })?;
        if !status.is_success() || v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
            return Err(v.get("error").and_then(|x| x.as_str()).unwrap_or("withdraw failed").to_string());
        }
        Ok(v)
    }

    pub async fn approval(&self, id: &str) -> Result<serde_json::Value, String> {
        let url = self.hub_url("approval", &format!("id={}", urlencode(id)));
        // Bounded, so one hung poll cannot outlast the caller's whole wait.
        let r = self.client.get(url).timeout(Duration::from_secs(10)).send().await.map_err(|e| e.without_url().to_string())?;
        let status = r.status();
        let text = r.text().await.map_err(|e| e.without_url().to_string())?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|_| {
            let snippet: String = text.chars().take(200).collect();
            format!("hub returned HTTP {status}: {snippet}")
        })?;
        if !status.is_success() || v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
            return Err(v.get("error").and_then(|x| x.as_str()).unwrap_or("approval lookup failed").to_string());
        }
        Ok(v)
    }

    /// Poll a pending approval every `wait.every` until it is decided or
    /// `wait.max` has passed. A poll that fails is retried until the deadline:
    /// the approval id is the caller's to keep either way.
    pub async fn wait_approval(&self, p: reply::Pending, wait: Wait) -> Settled {
        let deadline = tokio::time::Instant::now() + wait.max;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Settled::Pending(p);
            }
            tokio::time::sleep(wait.every.min(deadline - now)).await;
            if let Ok(v) = self.approval(&p.id).await {
                if let Some(s) = Settled::from_view(&v) {
                    return s;
                }
            }
        }
    }

    /// Where `reply` ends up: as is, or — when it is waiting for a human — after
    /// up to `wait` of polling for the decision.
    pub async fn settle(&self, reply: Reply, wait: Wait) -> Settled {
        match reply {
            Reply::Done(v) => Settled::Done(v),
            Reply::DryRun(v) => Settled::DryRun(v),
            Reply::Refused { error, blocked } => Settled::Refused { error, blocked },
            Reply::Pending(p) => self.wait_approval(p, wait).await,
        }
    }

    async fn send_relay(&self, target: &str, op: &Op) -> Result<reqwest::Response, String> {
        let action = op.hub_action.as_deref().unwrap_or(&op.path);
        let mut q = op.query.clone();
        if op.target_in == TargetIn::Query {
            q.push(("target".to_string(), target.to_string()));
        }
        let url = self.hub_url(action, &encode_query(&q));
        let rb = match op.method {
            Method::Get => self.client.get(url),
            Method::Post => self.client.post(url),
            Method::Put => self.client.put(url),
        };
        let inject = if op.target_in == TargetIn::JsonBody { Some(target) } else { None };
        let body = op.relay_body.as_ref().unwrap_or(&op.body);
        attach_body(rb.timeout(op.timeout), body, inject)
            .send()
            .await
            .map_err(|e| e.to_string())
    }
}

/// Rebuild the request body. `target_in_body` is the hub's JSON convention: the
/// agent addresses itself, so the caller's body is agent-shaped and the device
/// name is merged in only on the relay leg.
fn attach_body(
    rb: reqwest::RequestBuilder,
    body: &Body,
    target_in_body: Option<&str>,
) -> reqwest::RequestBuilder {
    match body {
        Body::Empty => rb,
        Body::Json(v) => match target_in_body {
            Some(t) => {
                let mut v = v.clone();
                if let Some(o) = v.as_object_mut() {
                    o.insert("target".to_string(), serde_json::json!(t));
                }
                rb.json(&v)
            }
            None => rb.json(v),
        },
        Body::Multipart { file_name, bytes, fields } => {
            let part = reqwest::multipart::Part::bytes(bytes.clone()).file_name(file_name.clone());
            let mut form = reqwest::multipart::Form::new().part("file", part);
            for (k, v) in fields {
                form = form.text(k.clone(), v.clone());
            }
            rb.multipart(form)
        }
        Body::Raw(bytes) => rb.header(reqwest::header::CONTENT_TYPE, "application/octet-stream").body(bytes.clone()),
    }
}

#[cfg(test)]
mod tests;
