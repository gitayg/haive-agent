// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The device's classifier (docs/PQ-CHANNEL.md section 6): the hub's tiers (`autonomy.rs`), its
// deny-list (`policy.rs`) and its safe-command allowlist (`cmdsafety.rs`), applied on the device
// to a request that arrived end to end, from the signed policy. Same input, same tier as the hub:
// `conformance.json` holds the cases both sides check.

use crate::cmdsafety;
use crate::policy::Policy;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Tier {
    Read,
    Change,
    Privileged,
    Blocked,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Read => "read",
            Tier::Change => "change",
            Tier::Privileged => "privileged",
            Tier::Blocked => "blocked",
        }
    }
    pub fn parse(s: &str) -> Option<Tier> {
        Some(match s {
            "read" => Tier::Read,
            "change" => Tier::Change,
            "privileged" => Tier::Privileged,
            "blocked" => Tier::Blocked,
            _ => return None,
        })
    }
}

/// The hub's default tier for each action a device endpoint can be (the hub's `autonomy::CATALOG`
/// for these names; `conformance.json` checks the two agree). Free-form command actions are
/// `privileged` unless every program in the line is on the allowlist.
pub const DEFAULTS: &[(&str, Tier, bool)] = &[
    ("screenshot", Tier::Read, false),
    ("camera", Tier::Read, false),
    ("logs", Tier::Read, false),
    ("download", Tier::Read, false),
    ("exec", Tier::Privileged, true),
    ("launch", Tier::Privileged, true),
    ("job_start", Tier::Privileged, true),
    ("job_stop", Tier::Change, false),
    ("input", Tier::Change, false),
    ("upload", Tier::Change, false),
    ("wake", Tier::Change, false),
    ("monitor", Tier::Change, false),
    ("monitor_note", Tier::Read, false),
    ("extra_screen", Tier::Read, false),
    ("persist", Tier::Change, false),
    ("update", Tier::Privileged, false),
    ("dissolve", Tier::Privileged, false),
    ("shell", Tier::Privileged, false),
];

pub fn default_tier(action: &str) -> Tier {
    DEFAULTS
        .iter()
        .find(|a| a.0 == action)
        .map(|a| a.1)
        .unwrap_or(Tier::Privileged)
}

pub fn free_form(action: &str) -> bool {
    DEFAULTS.iter().any(|a| a.0 == action && a.2)
}

/// What a device request is, in the hub's vocabulary.
#[derive(Clone, Debug, PartialEq)]
pub struct Op {
    /// The catalog action (`exec`, `download`, …), or `other` for an endpoint with no action.
    pub action: &'static str,
    /// The deny-list's kind for it (the hub's `capability::policy_kind`).
    pub policy_kind: &'static str,
    /// The command line, file path or other argument the deny-list sees.
    pub detail: String,
    /// The command line of a free-form action; empty otherwise.
    pub content: String,
}

fn query_param(query: &str, key: &str) -> String {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| percent_decode(v))
        .unwrap_or_default()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("x"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The action a device endpoint is. `path` may carry a query; `body` is the request body (read
/// for the command of `/exec` and `/jobs/start`).
pub fn op_of(method: &str, path: &str, body: &[u8]) -> Op {
    let (bare, query) = path.split_once('?').unwrap_or((path, ""));
    let json = || serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
    let cmd_of = |v: &serde_json::Value| {
        v.get("cmd")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string()
    };
    let simple = |action: &'static str, kind: &'static str, detail: String| Op {
        action,
        policy_kind: kind,
        detail,
        content: String::new(),
    };
    match bare {
        "/exec" => {
            let v = json();
            let cmd = cmd_of(&v);
            let detach = v.get("detach").and_then(|x| x.as_bool()).unwrap_or(false);
            Op {
                action: if detach { "launch" } else { "exec" },
                policy_kind: "exec",
                detail: cmd.clone(),
                content: cmd,
            }
        }
        "/jobs/start" => {
            let cmd = cmd_of(&json());
            Op {
                action: "job_start",
                policy_kind: "exec",
                detail: cmd.clone(),
                content: cmd,
            }
        }
        "/frame" | "/screen" | "/displays" => simple("screenshot", "screenshot", String::new()),
        "/logsearch" => simple("logs", "logs", query_param(query, "q")),
        "/chat/log" => simple("logs", "logs", String::new()),
        "/chat/push" => simple("input", "input", String::new()),
        "/camera" => simple("camera", "camera", String::new()),
        // The hub's words for them, which its deny-list goes by (`/m/sas`, `/m/clipboard`, `/m/input`).
        "/sas" => simple("input", "input", "ctrl-alt-del".into()),
        "/clipboard" if method == "GET" => simple("input", "input", "clipboard read".into()),
        "/clipboard" | "/clipboard/file" => simple("input", "input", "clipboard write".into()),
        "/input" => simple("input", "input", json().get("type").and_then(|x| x.as_str()).unwrap_or("").to_string()),
        "/screen/live" if json().get("mode").and_then(|x| x.as_str()) == Some("view") => simple("screenshot", "screenshot", "live view".into()),
        "/screen/live" => simple("input", "input", "live control".into()),
        "/wol" => simple("wake", "wake", String::new()),
        "/update" => simple("update", "update", String::new()),
        "/isolate" => simple("isolate", "isolate", String::new()),
        "/discover" | "/discover/status" | "/discover/stop" | "/identify" | "/fingerprint" => simple("discover", "discover", String::new()),
        "/dissolve" => simple("dissolve", "dissolve", String::new()),
        "/restart" => simple("update", "restart_agent", String::new()),
        "/persist" => simple("persist", "persist", String::new()),
        "/download" | "/list" | "/stat" | "/hash" => {
            simple("download", "download", query_param(query, "path"))
        }
        "/file-status" | "/xfer-status" => simple("download", "download", String::new()),
        "/upload" | "/fetch-file" | "/xfer-start" | "/xfer-part" => {
            simple("upload", "upload", query_param(query, "dir"))
        }
        "/jobs/logs" | "/jobs/list" | "/schedule/list" => simple("logs", "logs", String::new()),
        "/jobs/stop" | "/schedule/del" => simple("job_stop", "job_stop", String::new()),
        "/monitor" => simple("monitor", "monitor", String::new()),
        "/extra-screen" => simple("extra_screen", "extra_screen", String::new()),
        "/monitor/note" => simple("monitor_note", "monitor_note", String::new()),
        p if p.starts_with("/shell/") => simple("shell", "shell", String::new()),
        _ => simple("other", "other", String::new()),
    }
}

/// A classification: the tier and why.
#[derive(Clone, Debug, PartialEq)]
pub struct Class {
    pub tier: Tier,
    pub reason: String,
}

/// The first deny pattern `kind detail` matches (the hub's `policy::deny_match`).
pub fn deny_match<'a>(patterns: &'a [String], kind: &str, detail: &str) -> Option<&'a String> {
    let (stripped, spaced) = cmdsafety::normalize(&format!("{kind} {detail}"));
    patterns.iter().find(|pat| {
        let (p, _) = cmdsafety::normalize(pat);
        !p.is_empty() && (stripped.contains(&p) || spaced.contains(&p))
    })
}

/// Classify `op` on this device (`platform`: `linux`, `macos`, `windows`) under `policy`, in the
/// hub's order: the deny-list, the policy's override for the action, the allowlist for a free-form
/// command, the action's default. An endpoint with no action is `privileged`.
pub fn classify(policy: &Policy, op: &Op, platform: &str) -> Class {
    classify_as(policy, "", op, platform)
}

/// `classify` for a session the hub opened for MCP token `token` (its id, from the capability):
/// that token's override in `token_tiers` comes before the global one, as on the hub.
pub fn classify_as(policy: &Policy, token: &str, op: &Op, platform: &str) -> Class {
    let kind = op.policy_kind.to_ascii_lowercase();
    if policy
        .deny_actions
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&kind))
    {
        return Class {
            tier: Tier::Blocked,
            reason: format!("action '{}' is blocked by policy", op.policy_kind),
        };
    }
    if let Some(p) = deny_match(&policy.deny_patterns, &kind, &op.detail) {
        return Class {
            tier: Tier::Blocked,
            reason: format!("blocked by policy (matched '{p}')"),
        };
    }
    if let Some(t) = (!token.is_empty())
        .then(|| policy.token_tiers.get(token))
        .flatten()
        .and_then(|m| m.get(op.action))
        .and_then(|t| Tier::parse(t))
    {
        return Class {
            tier: t,
            reason: format!("token override: '{}' is {}", op.action, t.as_str()),
        };
    }
    if let Some(t) = policy.tiers.get(op.action).and_then(|t| Tier::parse(t)) {
        return Class {
            tier: t,
            reason: format!("policy override: '{}' is {}", op.action, t.as_str()),
        };
    }
    if free_form(op.action) {
        let safe: Vec<String> = match &policy.safe_commands {
            Some(s) => s.clone(),
            None => cmdsafety::DEFAULT_SAFE
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };
        return match cmdsafety::check(&op.content, &safe, platform) {
            Ok(()) => Class {
                tier: Tier::Change,
                reason: "every command runs an allowlisted read-only program".into(),
            },
            Err(why) => Class {
                tier: Tier::Privileged,
                reason: format!("needs approval: {why}"),
            },
        };
    }
    let t = default_tier(op.action);
    Class {
        tier: t,
        reason: format!("'{}' is {} by default", op.action, t.as_str()),
    }
}
