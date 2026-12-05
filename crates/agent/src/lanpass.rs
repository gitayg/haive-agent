// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The LAN password of a standalone agent: one started without `--relay` and without
//! `--password` / `SCREEN_PW`. Such an agent used to accept every LAN request; now it
//! generates a random password once, keeps it in `~/.it-ai/lan-password` (`0600` in a
//! `0700` directory on unix; on Windows the profile's ACL, as `relay.cred`), prints it
//! that one time, and reuses it silently on every later start.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use base64::Engine;

pub(crate) fn default_path() -> PathBuf {
    path_in(Path::new(&crate::persistence::home()))
}

pub(crate) fn path_in(home: &Path) -> PathBuf {
    home.join(".it-ai").join("lan-password")
}

/// The password the LAN listener requires. `given` (`--password`, else `SCREEN_PW`) wins
/// when non-empty; a relay-enrolled agent with none keeps its empty password (its per-device
/// token gates the LAN); otherwise the stored one, generated and announced on `out` the first
/// time. Empty only when that file can neither be read nor created, which leaves the LAN
/// listener refusing every request.
pub(crate) fn resolve(given: Option<String>, relay: bool, file: &Path, out: &mut dyn Write) -> String {
    if let Some(p) = given.filter(|p| !p.is_empty()) {
        return p;
    }
    if relay {
        return String::new();
    }
    match load_or_create(file) {
        Ok((pw, false)) => pw,
        Ok((pw, true)) => {
            let _ = writeln!(out, "   lan password: {pw}");
            let _ = writeln!(
                out,
                "   (generated once and saved in {} — LAN clients send it as the HTTP Basic password, e.g. curl -u admin:<password>; it is not printed again)",
                file.display()
            );
            pw
        }
        Err(e) => {
            eprintln!("error: no LAN password ({}: {e}) — LAN requests will be refused; set SCREEN_PW", file.display());
            String::new()
        }
    }
}

/// The stored password, or a new one written to `file`; `true` when it was just created.
pub(crate) fn load_or_create(file: &Path) -> io::Result<(String, bool)> {
    if let Some(pw) = load(file)? {
        return Ok((pw, false));
    }
    let pw = generate()?;
    #[cfg(unix)]
    secure::write(file, &pw)?;
    #[cfg(not(unix))]
    {
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(file)?;
        f.write_all(pw.as_bytes())?;
        f.sync_all()?;
    }
    Ok((pw, true))
}

fn load(file: &Path) -> io::Result<Option<String>> {
    #[cfg(unix)]
    let s = match secure::read(file)? {
        Some(s) => s,
        None => return Ok(None),
    };
    #[cfg(not(unix))]
    let s = match std::fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let pw = s.trim().to_string();
    Ok((!pw.is_empty()).then_some(pw))
}

/// 192 bits from the `it-ai-crypto` generator, URL-safe base64 (32 characters, no `:`).
fn generate() -> io::Result<String> {
    let b = it_ai_crypto::random_bytes::<24>().map_err(io::Error::other)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

#[cfg(unix)]
mod secure;

#[cfg(test)]
mod tests;
