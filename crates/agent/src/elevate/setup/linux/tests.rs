use super::*;

fn dir(t: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("it-ai-setup-{t}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn root_reads_only_plain_files_of_the_agents_account() {
    let (d, me) = (dir("read"), unsafe { libc::geteuid() });
    std::fs::write(d.join("a"), "x").unwrap();
    std::os::unix::fs::symlink(d.join("a"), d.join("link")).unwrap();
    assert_eq!(read_theirs(&d.join("a"), me).unwrap(), Some(b"x".to_vec()));
    assert_eq!(read_theirs(&d.join("none"), me).unwrap(), None);
    assert!(read_theirs(&d.join("link"), me).is_err() && read_theirs(&d, me).is_err());
    assert!(read_theirs(&d.join("a"), me + 1).is_err());
}

#[test]
fn undo_puts_back_what_was_there() {
    let d = dir("undo");
    std::fs::write(d.join("a"), "old").unwrap();
    let mut u = Undo::default();
    u.put(&d.join("a"), b"new", 0o600).unwrap();
    u.put(&d.join("b"), b"new", 0o600).unwrap();
    assert_eq!(std::fs::read(d.join("a")).unwrap(), b"new");
    assert_eq!(std::fs::metadata(d.join("b")).unwrap().mode() & 0o777, 0o600);
    u.undo();
    assert_eq!(std::fs::read(d.join("a")).unwrap(), b"old");
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
}

#[test]
fn a_program_others_can_change_is_not_run_as_root() {
    let d = dir("own");
    std::fs::write(d.join("x"), "").unwrap();
    assert!(!only_roots(&d.join("x")), "/tmp is everybody's");
    assert!(!only_roots(Path::new("relative")));
}
