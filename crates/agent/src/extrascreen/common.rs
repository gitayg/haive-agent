// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What the parts of the extra screen have in common on every system.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Mode {
    pub id: String,
    pub width: u32,
    pub height: u32,
    pub hertz: f64,
}

/// The monitor the picture goes on.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Screen {
    pub connector: String,
    pub current: String,
    pub scale: f64,
    pub modes: Vec<Mode>,
    /// How many monitors are on.
    pub monitors: usize,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "op", rename_all = "lowercase")]
pub(super) enum Ask {
    Read,
    Set { connector: String, mode: String, scale: Option<f64> },
}

pub(super) fn sorted(mut v: Vec<Mode>) -> Vec<Mode> {
    v.sort_by(|a, b| (b.width * b.height, b.width).cmp(&(a.width * a.height, a.width)).then(b.hertz.total_cmp(&a.hertz)));
    v.dedup_by(|a, b| a.id == b.id);
    v
}

/// Why a player is gone.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Over {
    Person,
    Failed(String),
}
