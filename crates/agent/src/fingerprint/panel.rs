//! Operator panels (HMIs). Weintek's are asked on the ports of Weintek's own list that say what is
//! open on them (FAQ 34, "HMI TCP Port List"), for a device with Weintek's hardware address only.
//!
//! Nothing is loaded, read or changed: a connection is opened and closed, and VNC is asked which
//! sign-in it wants. Port 2000 (pass-through) is left alone: a connection there can take the panel's
//! line to its controller away from it. The model is in none of these answers.
use std::io::{Read, Write};
use std::net::Ipv4Addr;

use super::{step, tcp, Found};

/// FTP, VNC, a cMT panel's own protocol, and loading a project.
const WEINTEK: [u16; 4] = [21, 5900, 8000, 20248];

pub fn is_weintek(maker: &str) -> bool {
    maker.to_lowercase().contains("weintek")
}

/// The open ones, asked one at a time.
pub fn weintek(ip: Ipv4Addr, f: &mut Found) -> Vec<u16> {
    step("looking for an operator panel's ports");
    let open: Vec<u16> = WEINTEK.into_iter().filter(|p| tcp(ip, *p).is_some()).collect();
    if open.contains(&5900) {
        step("checking who may view its screen");
        vnc(ip, 5900, f);
    }
    open
}

/// Whether VNC lets anyone in. It says which sign-ins it takes before asking for one; the connection
/// is closed there, so nobody signs in and the screen is not seen.
pub(super) fn vnc(ip: Ipv4Addr, port: u16, f: &mut Found) {
    let Some(free) = lets_anyone_in(ip, port) else { return };
    if free == Some(true) {
        f.weak("vnc-open", "high", "Its screen can be viewed over the network (VNC) without a password. Whoever does may be able to operate it. Set a password, or turn VNC off.".into());
    } else {
        f.weak("vnc", "medium", "Its screen can be viewed over the network (VNC). The picture and the keys pressed are not encrypted. Turn it off if nobody needs it.".into());
    }
}

/// `None`: not VNC. `Some(None)`: VNC, but it did not say.
fn lets_anyone_in(ip: Ipv4Addr, port: u16) -> Option<Option<bool>> {
    let mut s = tcp(ip, port)?;
    let mut v = [0; 12];
    s.read_exact(&mut v).ok()?;
    let minor: u16 = std::str::from_utf8(&v).ok()?.strip_prefix("RFB 003.")?.trim_end().parse().ok()?;
    let mut types = || {
        // 3.3: the server picks one. 3.7 on: it lists what it takes. None at all is a refusal.
        s.write_all(if minor >= 8 { b"RFB 003.008\n" } else if minor == 7 { b"RFB 003.007\n" } else { b"RFB 003.003\n" }).ok()?;
        if minor < 7 {
            let mut t = [0; 4];
            s.read_exact(&mut t).ok()?;
            return Some(vec![u8::try_from(u32::from_be_bytes(t)).ok()?]);
        }
        let mut n = [0];
        s.read_exact(&mut n).ok()?;
        let mut t = vec![0; n[0].into()];
        s.read_exact(&mut t).ok()?;
        Some(t)
    };
    Some(types().filter(|t| t.iter().any(|x| *x != 0)).map(|t| t.contains(&1)))
}
