// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// clipboard_read and clipboard_write (hub 3.66.0, agent 3.42.0): the desktop's clipboard
// through the hub's `/m/clipboard`. Both sit in the `input` tier, the read too: a
// clipboard often holds a password. The hub audits sizes and file names, never the text,
// and presses the paste keystroke itself, since it knows the device's platform.
use it_ai_direct::op::urlencode;
use it_ai_direct::reply::{self, Reply, Settled};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::{tool, tool_router, ErrorData};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::approval::settled_result;
use crate::{dry, err, Srv};

#[derive(Deserialize, schemars::JsonSchema)]
pub struct ClipReadArgs {
    device: String,
    /// true = only ask the hub what this would do; nothing is read
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct ClipWriteArgs {
    device: String,
    /// text to put on the clipboard (1 MB max)
    #[serde(default)]
    text: Option<String>,
    /// instead of text: full paths of files already on the device
    #[serde(default)]
    files: Option<Vec<String>>,
    /// then press the paste keystroke (Ctrl+V, or Cmd+V on a Mac) in the focused window
    #[serde(default)]
    paste: bool,
    /// true = only ask the hub what this would do; nothing is written
    #[serde(default)]
    dry_run: bool,
}

/// The device clipboard as text: the copied files, then the text as it is.
pub fn fmt_read(v: &Value) -> String {
    if v["dry_run"] == true || v["ok"] != true {
        return reply::result_text(v);
    }
    let mut out = Vec::new();
    let files: Vec<&Value> = v["files"].as_array().into_iter().flatten().collect();
    if !files.is_empty() {
        out.push(format!("{} file(s) on the clipboard:", files.len()));
        out.extend(files.iter().map(|f| {
            let what = if f["dir"] == true { "folder".to_string() } else { format!("{} bytes", f["size"].as_u64().unwrap_or(0)) };
            format!("  {} ({what})", f["path"].as_str().unwrap_or(""))
        }));
    }
    if let Some(t) = v["text"].as_str().filter(|t| !t.is_empty()) {
        out.push(t.to_string());
        if v["truncated"] == true {
            out.push("(truncated: only the first 1 MB is shown)".into());
        }
    }
    if out.is_empty() {
        out.push("(the clipboard is empty, or holds something other than text or files)".into());
    }
    out.join("\n")
}

pub fn fmt_write(v: &Value) -> String {
    if v["dry_run"] == true || v["ok"] != true {
        return reply::result_text(v);
    }
    match v["pasted"].as_bool() {
        Some(true) => "clipboard set, and the paste keystroke pressed".into(),
        Some(false) => "clipboard set, but the paste keystroke did not reach the device".into(),
        None => "clipboard set".into(),
    }
}

/// The body of a write: exactly one of text and files.
pub fn write_body(text: Option<&str>, files: Option<&[String]>) -> Result<Value, String> {
    match (text.filter(|t| !t.is_empty()), files.filter(|f| !f.is_empty())) {
        (Some(t), None) => Ok(json!({"text": t})),
        (None, Some(f)) => Ok(json!({"files": f})),
        _ => Err("give text or files, one of the two".into()),
    }
}

impl Srv {
    async fn clip(&self, rb: reqwest::RequestBuilder, fmt: &(dyn Fn(&Value) -> String + Sync)) -> Result<CallToolResult, ErrorData> {
        let fail = |e: String| CallToolResult::error(vec![ContentBlock::text(format!("[error] {e}"))]);
        let r = self.hub(rb).await?;
        // A hub before 3.66.0 has no such route and answers in plain text.
        if let Reply::Done(Value::String(s)) = &r {
            return Ok(fail(format!("{} (the clipboard tools need hub 3.66.0)", s.trim())));
        }
        Ok(match self.ctl.settle(r, self.wait).await {
            Settled::Refused { error, blocked: false } => fail(error),
            s => settled_result(s, fmt),
        })
    }
}

#[tool_router(router = clipboard_router, vis = "pub(crate)")]
impl Srv {
    #[tool(description = "Read what is on the clipboard of the device's desktop: its text (up to 1 MB), or the list of files copied there with their paths and sizes (download_file fetches one). Clipboards often hold passwords, so read it only when the task needs it: it counts as input, not as a read (a write token; the owner is notified), and is audited with sizes and file names, never the text. Needs a signed-in desktop, hub 3.66.0 and agent 3.42.0.")]
    async fn clipboard_read(&self, Parameters(a): Parameters<ClipReadArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let q = format!("target={}{}", urlencode(&target), dry(a.dry_run));
        self.clip(self.client().get(self.m("clipboard", &q)), &fmt_read).await
    }

    #[tool(description = "Put text, or files already on the device, on the clipboard of the device's desktop, replacing what is there. paste=true then presses Ctrl+V (Cmd+V on a Mac) in whatever window has focus: much faster and safer than type_text for long, multi-line or non-ASCII text. Give text or files, not both; push_file puts a local file on the device first. Audited with sizes and file names, never the text. Needs a signed-in desktop, hub 3.66.0 and agent 3.42.0.")]
    async fn clipboard_write(&self, Parameters(a): Parameters<ClipWriteArgs>) -> Result<CallToolResult, ErrorData> {
        let body = match write_body(a.text.as_deref(), a.files.as_deref()) {
            Ok(b) => b.to_string(),
            Err(e) => return Ok(CallToolResult::error(vec![ContentBlock::text(format!("[error] {e}"))])),
        };
        let target = self.resolve(&a.device).await.map_err(err)?;
        let q = format!("target={}{}{}", urlencode(&target), if a.paste { "&paste=1" } else { "" }, dry(a.dry_run));
        self.clip(self.client().post(self.m("clipboard", &q)).header("Content-Type", "application/json").body(body), &fmt_write).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_lists_files_then_the_text_untouched() {
        let v = json!({"ok": true, "text": "a\n b ", "files": [{"path": "/x/y.pdf", "size": 9, "dir": false}, {"path": "/x/d", "size": 0, "dir": true}]});
        assert_eq!(fmt_read(&v), "2 file(s) on the clipboard:\n  /x/y.pdf (9 bytes)\n  /x/d (folder)\na\n b ");
        assert!(fmt_read(&json!({"ok": true, "files": []})).contains("empty"));
        assert!(fmt_read(&json!({"ok": true, "text": "x", "truncated": true})).contains("truncated"));
    }

    #[test]
    fn a_write_takes_exactly_one_of_text_and_files() {
        let f = vec!["/a".to_string()];
        assert_eq!(write_body(Some("x"), None).unwrap(), json!({"text": "x"}));
        assert_eq!(write_body(None, Some(&f)).unwrap(), json!({"files": ["/a"]}));
        assert!(write_body(None, None).is_err() && write_body(Some("x"), Some(&f)).is_err() && write_body(Some(""), Some(&[])).is_err());
        assert_eq!(fmt_write(&json!({"ok": true})), "clipboard set");
        assert!(fmt_write(&json!({"ok": true, "pasted": false})).contains("did not reach"));
    }
}
