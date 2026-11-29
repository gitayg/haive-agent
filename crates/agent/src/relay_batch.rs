// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Batched polls (agent 3.20.0). The agent polls with `batch=1`; a hub that
// batches answers a JSON array of every request it has queued, in FIFO order,
// so k concurrent requests cost one poll round trip instead of k. A hub that
// does not ignores `batch=1` and answers one request as a JSON object, as before.

/// The requests one `/relay/poll` answer carries, each as the single-request JSON
/// `relay::serve_req` takes.
pub(crate) fn requests(body: &str) -> Vec<String> {
    if !body.trim_start().starts_with('[') {
        return vec![body.to_string()];
    }
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(serde_json::Value::Array(a)) => a.into_iter().map(|r| r.to_string()).collect(),
        _ => vec![body.to_string()],
    }
}

#[cfg(test)]
mod tests;
