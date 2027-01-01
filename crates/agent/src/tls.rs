// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Persistent self-signed certificate (generated once, reused across restarts).
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn ensure_cert(dir: &str, ip: &str, hostnames: &[String]) -> Option<(Vec<u8>, Vec<u8>)> {
    let d = PathBuf::from(dir);
    let cert_p = d.join("cert.pem");
    let key_p = d.join("key.pem");
    if cert_p.exists() && key_p.exists() {
        // The private key may predate the permission hardening below; tighten it in place.
        let _ = restrict_key(&key_p);
        return Some((fs::read(&cert_p).ok()?, fs::read(&key_p).ok()?));
    }
    let mut sans: Vec<String> = hostnames.to_vec();
    sans.push(ip.to_string());
    let ck = rcgen::generate_simple_self_signed(sans).ok()?;
    let cert_pem = ck.cert.pem().into_bytes();
    let key_pem = ck.key_pair.serialize_pem().into_bytes();
    let _ = fs::create_dir_all(&d);
    // The directory holds the TLS private key: keep it owner-only on unix.
    restrict_dir(&d);
    let _ = fs::write(&cert_p, &cert_pem); // public certificate: default perms are fine
    // The private key must never be world-readable (a local user could stand up a
    // MITM TLS endpoint for the LAN listener). Create it 0600 from the start.
    let _ = write_key(&key_p, &key_pem);
    Some((cert_pem, key_pem))
}

/// Write the private key, owner read/write only on unix.
fn write_key(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Tighten an existing key file to 0600 (unix); no-op elsewhere.
fn restrict_key(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = fs::metadata(path)?.permissions().mode() & 0o777;
        if m != 0o600 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Keep the key directory owner-only on unix (on Windows the profile ACL applies).
fn restrict_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}
