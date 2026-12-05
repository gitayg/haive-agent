use std::path::PathBuf;

use super::*;

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("it-ai-lanpass-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn first_start_generates_persists_owner_only_and_prints_it_once() {
    let home = scratch("first");
    let file = path_in(&home);
    let mut out = Vec::new();
    let pw = resolve(None, false, &file, &mut out);
    let printed = String::from_utf8(out).unwrap();
    assert_eq!(pw.len(), 32, "24 random bytes, URL-safe base64: {pw}");
    assert!(pw.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'), "{pw}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), pw);
    assert!(printed.contains(&format!("lan password: {pw}")), "{printed}");
    assert!(printed.contains(&file.display().to_string()), "{printed}");
    assert_eq!(printed.lines().count(), 2, "{printed}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(file.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    }
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_later_start_reuses_it_and_prints_nothing() {
    let home = scratch("again");
    let file = path_in(&home);
    let first = resolve(None, false, &file, &mut Vec::new());
    let mut out = Vec::new();
    assert_eq!(resolve(None, false, &file, &mut out), first);
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert_eq!(resolve(Some(String::new()), false, &file, &mut out), first, "an empty SCREEN_PW is no password");
    assert!(out.is_empty());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn two_starts_on_two_homes_get_different_passwords() {
    let (a, b) = (scratch("a"), scratch("b"));
    assert_ne!(resolve(None, false, &path_in(&a), &mut Vec::new()), resolve(None, false, &path_in(&b), &mut Vec::new()));
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

#[test]
fn screen_pw_overrides_and_nothing_is_written() {
    let home = scratch("given");
    let file = path_in(&home);
    let mut out = Vec::new();
    assert_eq!(resolve(Some("hunter2".into()), false, &file, &mut out), "hunter2");
    assert!(out.is_empty());
    assert!(!file.exists());
    let stored = resolve(None, false, &file, &mut Vec::new());
    assert_eq!(resolve(Some("hunter2".into()), false, &file, &mut out), "hunter2", "a given password wins over a stored one");
    assert_ne!(stored, "hunter2");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_relay_enrolled_agent_gets_no_generated_password() {
    let home = scratch("relay");
    let file = path_in(&home);
    let mut out = Vec::new();
    assert_eq!(resolve(None, true, &file, &mut out), "");
    assert_eq!(resolve(Some("pw".into()), true, &file, &mut out), "pw");
    assert!(out.is_empty());
    assert!(!file.exists());
}

#[cfg(unix)]
#[test]
fn a_readable_file_is_tightened_and_still_used() {
    use std::os::unix::fs::PermissionsExt;
    let home = scratch("loose");
    let file = path_in(&home);
    let pw = resolve(None, false, &file, &mut Vec::new());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(resolve(None, false, &file, &mut Vec::new()), pw);
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn a_planted_link_is_neither_written_through_nor_read() {
    let home = scratch("link");
    let file = path_in(&home);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let victim = home.join("victim");
    std::fs::write(&victim, "attacker-chosen").unwrap();
    std::os::unix::fs::symlink(&victim, &file).unwrap();
    assert_eq!(resolve(None, false, &file, &mut Vec::new()), "", "a password must not come from a link");
    assert!(load_or_create(&file).is_err());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "attacker-chosen", "the link target was written");
    let _ = std::fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn a_linked_directory_or_a_hard_link_is_refused() {
    let home = scratch("dirlink");
    let elsewhere = home.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, home.join(".it-ai")).unwrap();
    let file = path_in(&home);
    assert!(load_or_create(&file).is_err(), "wrote through a linked .it-ai");
    assert!(!elsewhere.join("lan-password").exists());
    let home2 = scratch("hardlink");
    let file2 = path_in(&home2);
    std::fs::create_dir_all(file2.parent().unwrap()).unwrap();
    let other = home2.join("other");
    std::fs::write(&other, "shared").unwrap();
    std::fs::hard_link(&other, &file2).unwrap();
    assert!(load_or_create(&file2).is_err(), "used a file with a second hard link");
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "shared");
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&home2);
}
