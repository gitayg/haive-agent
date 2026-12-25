use super::*;

#[test]
fn what_sudo_and_su_say_is_told_plainly_and_never_the_password() {
    let r = |t: &str| refusal(t, "hunter2", "pat");
    assert!(r("Sorry, try again.\nsudo: 1 incorrect password attempt\n").1);
    assert!(r("su: Authentication failure\r\n").1);
    let (e, wrong) = r("pat is not in the sudoers file.\n");
    assert!(!wrong && e.contains("may not use sudo"), "{e}");
    assert!(r("su: user pat does not exist or the user entry does not contain all the required fields").0.contains("no account pat"));
    let (e, _) = r("something odd hunter2\n");
    assert!(e.contains("something odd") && !e.contains("hunter2"), "{e}");
}

#[test]
fn only_account_names_reach_a_command_line() {
    assert!(["root", "pat", "DOM\\pat", "pat@corp.example", "a-b_c.d"].iter().all(|a| account_ok(a)));
    assert!(["", "-c", "a b", "a;b", "$(x)", "a'b", "a\nb"].iter().all(|a| !account_ok(a)));
}

#[test]
fn a_line_counts_once_it_is_whole() {
    assert_eq!(said("x ITAI-SETUP failed: no ro", FAILED), None);
    assert_eq!(said("x ITAI-SETUP failed: no room\r\ny", FAILED).as_deref(), Some("no room"));
}

#[test]
fn a_sealed_request_opens_once_and_only_with_its_key() {
    // Nothing sealed: the key is spent all the same.
    *KEY.lock().unwrap() = Some(Key { id: "k".into(), key: it_ai_crypto::browserbox::OneTime::new().unwrap(), born: Instant::now() });
    let v = json!({"kid": "k", "pk": "00", "iv": "00", "ct": "00"});
    assert!(unseal(&v).err().unwrap().contains("intact"));
    assert!(unseal(&v).err().unwrap().contains("expired"));
}
