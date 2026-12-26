use super::*;

#[test]
fn anything_but_a_plain_no_asks_for_the_limits() {
    for (v, want) in [(json!({}), false), (json!({"as_user": false}), false), (json!({"as_user": null}), false), (json!({"as_user": true}), true), (json!({"as_user": "yes"}), true), (json!({"as_user": 0}), true)] {
        assert_eq!(wanted(&v), want, "{v}");
    }
}

#[test]
fn the_agents_own_commands_are_not_served() {
    assert_eq!(exec("it-ai:os-updates/install", false, 5).1, 403);
}

#[cfg(target_os = "linux")]
mod linux {
    use super::super::unix::{at_the_screen, start, Account};
    use super::*;

    #[test]
    fn the_person_at_the_screen_is_found_and_the_sign_in_screen_is_not() {
        let gdm = "   c1  120 gdm    seat0 tty1\n";
        assert_eq!(at_the_screen(gdm), None);
        assert_eq!(at_the_screen(&format!("{gdm}    7    0 root   seat0 tty3\n    3 1000 barak  seat0 2411 user tty2 no -\n")), Some(1000));
        assert_eq!(at_the_screen("    9 1001 someone  -  pts/0\n"), None, "someone over SSH is not at the screen");
        assert_eq!(at_the_screen("2 734401104 ad\\user seat0 tty2\n"), Some(734401104));
    }

    fn nobody() -> Account {
        Account { name: "nobody".into(), uid: 65534, gid: 65534, home: "/nonexistent".into() }
    }

    fn run(cmd: &str) -> (i32, String) {
        let ((o, out, t1), (e, err, t2)) = (Output::open().unwrap(), Output::open().unwrap());
        let mut p = start(cmd, None, o, e, &nobody(), true).unwrap();
        let c = p.wait();
        settle([t1, t2]);
        (c, out.text().0 + &err.text().0)
    }

    // The rest needs root, as in CI containers; elsewhere there is nothing to change from.
    fn root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn root_becomes_the_account_with_nothing_left_of_its_own() {
        if !root() {
            return;
        }
        std::env::set_var("ITAI_TEST_SECRET", "s3cret");
        let (c, out) = run("id -u; id -G; pwd; env; grep -E 'NoNewPrivs|CapEff|CapPrm|Groups' /proc/self/status; echo out > /dev/stdout; echo err > /dev/stderr");
        assert_eq!(c, 0, "{out}");
        assert!(out.starts_with("65534\n65534\n/\n"), "{out}");
        assert!(!out.contains("s3cret"), "{out}");
        assert!(out.contains("NoNewPrivs:\t1") && out.contains("CapEff:\t0000000000000000") && out.contains("CapPrm:\t0000000000000000"), "{out}");
        assert!(out.contains("out\n") && out.contains("err\n"), "{out}");
        let (c, out) = run("cat /etc/shadow; touch /etc/it-ai-test; kill -0 1");
        assert!(c != 0 && out.contains("denied"), "{out}");
        assert!(!std::path::Path::new("/etc/it-ai-test").exists());
    }

    #[test]
    fn a_set_user_id_program_gives_nothing() {
        if !root() {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let p = std::path::PathBuf::from(format!("/usr/local/bin/it-ai-suid-test-{}", std::process::id()));
        std::fs::copy("/usr/bin/id", &p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let (_, out) = run(&format!("{} -u", p.display()));
        let _ = std::fs::remove_file(&p);
        assert_eq!(out.trim(), "65534");
    }

    #[test]
    fn a_background_program_holds_nothing_up_and_much_output_is_cut() {
        if !root() {
            return;
        }
        let t = Instant::now();
        assert_eq!(run("sleep 20 & echo hi").1, "hi\n");
        assert!(t.elapsed() < Duration::from_secs(5));
        assert_eq!(run("head -c 1000000 /dev/zero").1.len(), MAX_OUTPUT);
    }

    #[test]
    fn a_folder_the_account_may_not_enter_is_refused() {
        if !root() {
            return;
        }
        let (o, e) = (Output::open().unwrap().0, Output::open().unwrap().0);
        assert!(start("pwd", Some("/root"), o, e, &nobody(), true).is_err() || std::fs::metadata("/root").is_ok_and(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 1 != 0));
    }

    #[test]
    fn root_is_never_the_account() {
        if !root() {
            return;
        }
        let (o, e) = (Output::open().unwrap().0, Output::open().unwrap().0);
        let a = Account { name: "root".into(), uid: 0, gid: 0, home: "/root".into() };
        assert!(start("id", None, o, e, &a, true).is_err());
    }
}
