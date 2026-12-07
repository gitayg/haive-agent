// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick
//
// The hub's `crates/hub/src/cmdsafety.rs`, kept the same on both sides: `conformance.json`
// (this crate's root, and the hub's copy of it) is run by both test suites, so a change that
// makes the device and the hub disagree on a command fails one of them.

// Is a free-form command line safe to run without a human (hub 3.18.0)?
//
// Not a denylist: a denylist of dangerous words loses to `/sbin/reboot`, `re\boot`,
// `"reb""oot"` or `$(reboot)`. Instead every command in the line must start with a
// program on an explicit allowlist of read-ish binaries, compared EXACTLY by basename.
// Obfuscation can only produce a name that is not on the list, which then needs
// approval. Anything the parser does not fully understand — redirection, unbalanced
// quotes, a program outside a system directory, an empty line — is not safe.
//
// The list is deliberately small and contains no shell, interpreter or program that
// can run another program (`sh`, `bash`, `cmd`, `powershell`, `python`, `env`,
// `xargs`, `find`, `awk`, `sudo`, …), and nothing that writes with ordinary arguments
// (`sort -o`, `uniq in out`, `tee`, `date -s`, `hostname x`, `ip link set`). An admin
// replaces it with policy.json `"safe_commands": [...]`; never add a shell to it —
// that makes every command auto-run.
use std::path::Path;

pub const DEFAULT_SAFE: &[&str] = &[
    "uname",
    "whoami",
    "id",
    "uptime",
    "df",
    "free",
    "ps",
    "nproc",
    "arch",
    "getconf",
    "lscpu",
    "lsblk",
    "lsusb",
    "lspci",
    "which",
    "where",
    "echo",
    "ls",
    "dir",
    "cat",
    "head",
    "tail",
    "wc",
    "grep",
    "egrep",
    "fgrep",
    "findstr",
    "cut",
    "stat",
    "du",
    "ping",
    "nslookup",
    "dig",
    "host",
    "traceroute",
    "tracert",
    "netstat",
    "sw_vers",
    "vm_stat",
    "system_profiler",
    "systeminfo",
    "tasklist",
    "ver",
    "ipconfig",
    // Hashes a file and prints it; no option writes (`-c` only reads a list to check).
    "sha256sum",
    // Read cmdlets only. Never the pipeline cmdlets that take a scriptblock
    // (Where-Object, Select-Object, Sort-Object, ForEach-Object, Format-*,
    // Measure-Object): `{ … }` runs arbitrary code. `{` is refused anyway.
    "get-process",
    "get-service",
    "get-computerinfo",
    "get-ciminstance",
    "get-wmiobject",
    "get-childitem",
    "get-content",
    "get-date",
    "get-hotfix",
    "get-netipaddress",
    "get-netadapter",
    "get-volume",
    "get-disk",
    "get-eventlog",
    "get-winevent",
    "select-string",
    "test-connection",
    "resolve-dnsname",
    "get-filehash",
    "test-path",
    // `type`: cmd.exe prints a file, PowerShell's alias for Get-Content, sh's
    // builtin that says what a name is. Reads in all three.
    "type",
];

/// Programs that are safe only with these exact arguments (read forms of a tool
/// whose other forms change state): `ipconfig` alone or `/all`, not `/release`.
fn args_ok(prog: &str, args: &[String]) -> bool {
    match prog {
        "ipconfig" => args.iter().all(|a| a.eq_ignore_ascii_case("/all")),
        _ => true,
    }
}

/// Directories an allowlisted program may be named by path from.
const SYSTEM_DIRS: &[&str] = &[
    "/bin",
    "/usr/bin",
    "/sbin",
    "/usr/sbin",
    "c:\\windows\\system32",
    "c:/windows/system32",
];

/// Why `c` is refused wherever it appears, quoted or not; None when it is not.
fn refused(c: char, windows: bool) -> Option<&'static str> {
    Some(match c {
        '$' => "is expansion or substitution in sh and PowerShell",
        '%' if windows => "is variable expansion in cmd.exe",
        '!' if windows => "is delayed variable expansion in cmd.exe",
        '`' => "is command substitution in sh and the escape character in PowerShell",
        '{' | '}' => "is a scriptblock in PowerShell",
        '@' => "is a splat, array or hashtable in PowerShell",
        '(' | ')' => "is a subexpression or grouping",
        '<' | '>' => "is redirection",
        '^' if windows => "is the escape character in cmd.exe",
        _ => return None,
    })
}

/// Split into commands on `;` `&` `|` (so `&&` `||` too) and newlines. Returns
/// Err(reason naming the first offending character) — not safe — for anything sh,
/// cmd.exe and PowerShell might read differently:
/// - expansion or substitution of any kind: `$` (`$VAR`, `${…}`, `$(…)`), backticks
///   (sh substitution, PowerShell's escape), `{` `}` `@` (PowerShell scriptblocks,
///   `@{…}`, `@(…)`), `(` `)` (subexpressions, grouping);
/// - redirection `<` `>`;
/// - any non-ASCII character (smart quotes `“ ” ‘ ’`, fullwidth `＂ ＇`, other confusables);
/// - a separator or a caret inside quotes, a backslash immediately before a quote
///   inside quotes (`"\" & reboot "` is one quoted argument to sh but runs `reboot`
///   under cmd.exe), and unbalanced quotes;
/// - on Windows, or when the platform is unknown: `%` (`%VAR%`), `!` (`!VAR!`) and
///   a caret `^` (cmd.exe's escape) anywhere. Under `sh -c` they are literal.
///
/// Any other backslash is a literal character, never an escape, so it can't join or
/// hide a separator (`a\&reboot` is two commands here, as in cmd.exe), and inside
/// quotes it is a Windows path (`"C:\Program Files\x"`): without a quote after it,
/// sh leaves the quoting where cmd.exe does.
fn segments(line: &str, windows: bool) -> Result<Vec<Vec<String>>, String> {
    let mut cmds: Vec<Vec<String>> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if !c.is_ascii() {
            return Err(format!("non-ASCII character U+{:04X}", c as u32));
        }
        if let Some(why) = refused(c, windows) {
            return Err(format!("'{c}' {why}"));
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if let ('\\', Some(&n @ ('"' | '\''))) = (c, chars.peek()) {
                return Err(format!(
                    "a backslash before a quote ('\\{n}') is read differently by sh and cmd.exe"
                ));
            } else if matches!(c, ';' | '&' | '|' | '\n' | '\r' | '^') {
                return Err(format!("'{}' inside quotes", c.escape_default()));
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                in_word = true;
            }
            ';' | '&' | '|' | '\n' | '\r' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
                if !words.is_empty() {
                    cmds.push(std::mem::take(&mut words));
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unbalanced quotes".into());
    }
    if in_word {
        words.push(cur);
    }
    if !words.is_empty() {
        cmds.push(words);
    }
    Ok(cmds)
}

/// The basename `argv0` runs, lowercased with `.exe` dropped, or None when it is
/// named by a path outside the system directories.
pub fn program(argv0: &str) -> Option<String> {
    let a = argv0.to_ascii_lowercase();
    if a.contains('/') || a.contains('\\') {
        let sep = a.rfind(['/', '\\'])?;
        let dir = a[..sep].trim_end_matches(['/', '\\']);
        if !SYSTEM_DIRS.contains(&dir) {
            return None;
        }
    }
    let base = Path::new(&a.replace('\\', "/"))
        .file_name()?
        .to_string_lossy()
        .into_owned();
    Some(base.strip_suffix(".exe").unwrap_or(&base).to_string())
}

/// `Ok` when every command in `line` runs an allowlisted program; `Err(reason)` otherwise.
/// `platform` is the device's (`windows`, `macos`, `linux`); anything but a known
/// non-Windows platform gets the Windows rules too.
pub fn check(line: &str, safe: &[String], platform: &str) -> Result<(), String> {
    let windows = !matches!(platform, "linux" | "macos");
    let cmds = segments(line, windows)?;
    if cmds.is_empty() {
        return Err("empty command".into());
    }
    for words in &cmds {
        let prog = match program(&words[0]) {
            Some(p) => p,
            None => {
                return Err(format!(
                    "'{}' is run by path from outside the system directories",
                    words[0]
                ))
            }
        };
        if !safe.iter().any(|s| s.eq_ignore_ascii_case(&prog)) {
            return Err(format!("'{prog}' is not on the safe-command allowlist"));
        }
        if !args_ok(&prog, &words[1..]) {
            return Err(format!("'{prog}' is safe only in its read-only form"));
        }
    }
    Ok(())
}

/// Normalize text for deny-list matching: lowercase, quotes, backticks, carets and
/// backslash escapes removed, whitespace collapsed. `/` and `\` become word breaks
/// in the second form, so a pattern matches a program named by path too.
pub fn normalize(s: &str) -> (String, String) {
    let lower = s.to_ascii_lowercase();
    let stripped: String = lower
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '`' | '^' | '\\'))
        .collect();
    let collapse = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let spaced: String = lower
        .chars()
        .map(|c| if c == '/' || c == '\\' { ' ' } else { c })
        .filter(|c| !matches!(c, '"' | '\'' | '`' | '^'))
        .collect();
    (collapse(&stripped), collapse(&spaced))
}
