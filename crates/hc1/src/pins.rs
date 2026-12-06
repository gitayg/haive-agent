// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Which hub key a client trusts, docs/PQ-CHANNEL.md section 2: a fixed fingerprint
// (`HIVE_HUB_KEY`) wins; otherwise the first key a hub shows is pinned in a file (trust on first
// use) and every later key must match it.

use std::path::PathBuf;
use std::sync::Mutex;

use crate::Error;

pub struct Pins {
    fixed: Option<String>,
    file: Option<PathBuf>,
    lock: Mutex<()>,
}

fn norm(fp: &str) -> String {
    fp.trim().to_ascii_lowercase().replace([':', ' '], "")
}

impl Pins {
    /// `fixed`: a fingerprint to require (HIVE_HUB_KEY). `file`: where TOFU pins are kept
    /// (JSON `{hub url: fingerprint}`), or None to keep none (fixed or nothing).
    pub fn new(fixed: Option<String>, file: Option<PathBuf>) -> Pins {
        Pins { fixed: fixed.filter(|s| !s.trim().is_empty()), file, lock: Mutex::new(()) }
    }

    /// HIVE_HUB_KEY and `~/.it-ai/hub-keys.json` (`dir` overrides `~/.it-ai`).
    pub fn from_env(dir: Option<PathBuf>) -> Pins {
        let dir = dir.or_else(|| std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(|h| PathBuf::from(h).join(".it-ai")));
        Pins::new(std::env::var("HIVE_HUB_KEY").ok(), dir.map(|d| d.join("hub-keys.json")))
    }

    fn read(&self) -> serde_json::Map<String, serde_json::Value> {
        self.file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    }

    pub fn get(&self, hub: &str) -> Option<String> {
        self.fixed.clone().or_else(|| self.read().get(hub).and_then(|v| v.as_str()).map(String::from))
    }

    pub fn check_or_pin(&self, hub: &str, offered: &str) -> Result<(), Error> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = &self.fixed {
            return if norm(f) == norm(offered) { Ok(()) } else { Err(Error::PinMismatch { pinned: f.clone(), offered: offered.into() }) };
        }
        let mut all = self.read();
        match all.get(hub).and_then(|v| v.as_str()) {
            Some(p) if norm(p) == norm(offered) => Ok(()),
            Some(p) => Err(Error::PinMismatch { pinned: p.to_string(), offered: offered.into() }),
            None => {
                eprintln!("hc1: pinned the key of {hub} on first use: {offered}");
                if let Some(f) = &self.file {
                    all.insert(hub.to_string(), serde_json::json!(offered));
                    if let Some(d) = f.parent() {
                        let _ = std::fs::create_dir_all(d);
                    }
                    let tmp = f.with_extension("json.tmp");
                    if std::fs::write(&tmp, serde_json::to_vec_pretty(&serde_json::Value::Object(all)).unwrap_or_default()).is_ok() {
                        let _ = std::fs::rename(&tmp, f);
                    }
                }
                Ok(())
            }
        }
    }
}
