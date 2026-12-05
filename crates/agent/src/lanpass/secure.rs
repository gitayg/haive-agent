// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The password file is opened the way the agent log is (`logfile.rs`): the `.it-ai`
//! directory and the file without following a link, both owned by this uid, the file a
//! regular file with one link, and modes fixed on the open descriptors. A root agent whose
//! home another user can write to must neither write its password through a planted link
//! nor read one an attacker chose.
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::entryclean::securefs::{cstr, cvt, fstat, open_at};
use crate::logfile::{check_log, check_log_dir};

fn refused(what: &Path, why: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{} {why}", what.display()))
}

fn dir_fd(file: &Path, create: bool) -> io::Result<Option<(OwnedFd, CString)>> {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name()) else {
        return Err(io::Error::other("not a file path"));
    };
    let cdir = cstr(dir.as_os_str().as_bytes())?;
    if create {
        if let Some(home) = dir.parent() {
            std::fs::create_dir_all(home)?;
        }
        unsafe { libc::mkdir(cdir.as_ptr(), 0o700) };
    }
    let dfd = match cvt(unsafe { libc::open(cdir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) }) {
        Ok(fd) => unsafe { OwnedFd::from_raw_fd(fd) },
        Err(e) if !create && e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(refused(dir, format!("cannot be opened as a directory without following a link ({e})"))),
    };
    let m = fstat(dfd.as_raw_fd())?;
    check_log_dir(&m, unsafe { libc::geteuid() }).map_err(|why| refused(dir, why))?;
    if m.mode & 0o777 != 0o700 {
        cvt(unsafe { libc::fchmod(dfd.as_raw_fd(), 0o700) })?;
    }
    Ok(Some((dfd, cstr(name.as_bytes())?)))
}

fn checked(fd: OwnedFd, file: &Path) -> io::Result<File> {
    let m = fstat(fd.as_raw_fd())?;
    check_log(&m, unsafe { libc::geteuid() }).map_err(|why| refused(file, why))?;
    if m.mode & 0o777 != 0o600 {
        cvt(unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) })?;
        if m.mode & 0o077 != 0 {
            eprintln!("SECURITY: {} was mode {:04o} and has been tightened to 0600; treat the LAN password as exposed.", file.display(), m.mode & 0o777);
        }
    }
    Ok(File::from(fd))
}

/// The file's contents, or None when it (or its directory) does not exist.
pub(super) fn read(file: &Path) -> io::Result<Option<String>> {
    let Some((dfd, name)) = dir_fd(file, false)? else { return Ok(None) };
    let fd = match open_at(dfd.as_raw_fd(), &name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(refused(file, format!("cannot be opened without following a link ({e})"))),
    };
    let mut s = String::new();
    checked(fd, file)?.read_to_string(&mut s)?;
    Ok(Some(s))
}

/// Replace the file's contents; truncated only after the checks passed on the open file.
pub(super) fn write(file: &Path, text: &str) -> io::Result<()> {
    let (dfd, name) = dir_fd(file, true)?.ok_or_else(|| io::Error::other("no directory"))?;
    let fd = open_at(dfd.as_raw_fd(), &name, libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0o600)
        .map_err(|e| refused(file, format!("cannot be opened without following a link ({e})")))?;
    let mut f = checked(fd, file)?;
    f.set_len(0)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}
