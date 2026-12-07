// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Strict governance (docs/PQ-CHANNEL.md section 6), shared by the agent (which enforces it), the
//! controllers (`itai`, it-ai-mcp) and, through `conformance.json`, the hub.
//!
//! - `policy`: the hub-signed policy a device holds, and the rules for replacing it.
//! - `classify` + `cmdsafety`: the hub's tiers, deny-list and safe-command allowlist, on the device.
//! - `approval`: approval requests sealed to the approvers, and their signed decisions.
//! - `audit`: the device-signed, hash-chained audit records, sealed to the org's audit key.

pub mod approval;
pub mod audit;
pub mod classify;
pub mod cmdsafety;
pub mod policy;

/// The cases the device's classifier and the hub's must decide the same way. The hub keeps a copy
/// of this file and runs it against its own code.
pub const CONFORMANCE: &str = include_str!("../conformance.json");

#[cfg(test)]
mod tests;
