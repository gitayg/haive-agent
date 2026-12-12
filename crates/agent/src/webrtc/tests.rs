use super::*;

#[test]
fn only_private_ipv4_addresses_are_offered() {
    for ok in ["10.0.0.5", "172.16.3.4", "172.31.255.1", "192.168.1.20"] {
        assert!(offerable(&ok.parse().unwrap()), "{ok}");
    }
    for no in ["8.8.8.8", "172.32.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "fe80::1", "fd00::1", "::1"] {
        assert!(!offerable(&no.parse().unwrap()), "{no}");
    }
}

#[test]
fn a_shell_that_does_not_exist_gets_no_channel() {
    let r = answer("no-such-shell", "v=0\r\n");
    assert!(matches!(r, Err((404, _))), "{r:?}");
}
