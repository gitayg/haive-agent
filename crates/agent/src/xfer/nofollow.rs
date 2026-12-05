//! Files a transfer writes beside its destination (`.itai-part`, `.itai-xfer.tmp`)
//! are never opened through a link. The agent may run as root or SYSTEM, and the
//! destination folder may be writable by a local user, who could otherwise plant a
//! link there and have the agent truncate and write its target.
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

pub fn is_link(p: &Path) -> bool {
    std::fs::symlink_metadata(p).map(|m| is_link_meta(&m)).unwrap_or(false)
}

#[cfg(windows)]
fn is_link_meta(m: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link_meta(m: &std::fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

/// A new, empty file at `p`, replacing whatever entry was there (a link is removed,
/// not followed). `create_new` refuses a link planted in between.
pub fn create_fresh(p: &Path) -> io::Result<File> {
    match std::fs::remove_file(p) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    OpenOptions::new().write(true).create_new(true).open(p)
}

/// Open an existing regular file for writing, refusing a link.
pub fn open_write(p: &Path) -> io::Result<File> {
    if is_link(p) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "refusing to write through a link"));
    }
    let mut o = OpenOptions::new();
    o.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    o.open(p)
}
