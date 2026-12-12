use super::*;

#[test]
fn add_rule_is_port_scoped_to_the_local_subnet_off_public_networks() {
    assert_eq!(
        add_args(8765).join(" "),
        "advfirewall firewall add rule name=\"IT-AI LAN direct\" dir=in action=allow protocol=TCP \
         localport=8765 remoteip=localsubnet profile=domain,private"
    );
}

#[test]
fn add_rule_uses_the_port_it_is_given() {
    assert!(add_args(9001).contains(&"localport=9001".to_string()));
    assert!(!add_args(9001).iter().any(|a| a.contains("8765")));
}

#[test]
fn delete_rule_names_the_same_rule() {
    assert_eq!(delete_args().join(" "), "advfirewall firewall delete rule name=\"IT-AI LAN direct\"");
    assert_eq!(delete_args()[4], add_args(1)[4], "delete must name exactly the rule add creates");
}

#[test]
fn the_webrtc_rule_is_the_same_rule_over_udp_under_its_own_name() {
    assert_eq!(
        add_udp_args(8765).join(" "),
        "advfirewall firewall add rule name=\"IT-AI LAN direct (WebRTC)\" dir=in action=allow protocol=UDP \
         localport=8765 remoteip=localsubnet profile=domain,private"
    );
    assert_eq!(delete_udp_args()[4], add_udp_args(1)[4], "delete must name exactly the rule add creates");
    assert_ne!(delete_udp_args()[4], delete_args()[4], "removing one rule must not remove the other");
}
