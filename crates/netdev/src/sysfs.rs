//! What an interface is, from sysfs.

use crate::Kind;
use std::{fs, path::Path};

/// From the interface's directory in sysfs.
/// https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-class-net
pub(crate) fn kind(name: &str) -> Kind {
    class(&Path::new("/sys/class/net").join(name))
}

fn class(dir: &Path) -> Kind {
    let read = |f: &str| fs::read_to_string(dir.join(f)).unwrap_or_default();
    let uevent = read("uevent");
    let devtype = uevent.lines().find_map(|l| l.strip_prefix("DEVTYPE="));
    if dir.join("tun_flags").exists() || devtype == Some("wireguard") {
        return Kind::Vpn;
    }
    if devtype == Some("wlan") || dir.join("phy80211").exists() || dir.join("wireless").exists() {
        return Kind::WiFi;
    }
    if devtype == Some("wwan") {
        return Kind::Cellular;
    }
    // ARPHRD_ETHER, from linux/if_arp.h.
    match read("type").trim() {
        "1" => Kind::Ethernet,
        _ => Kind::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interfaces_are_classed_by_sysfs() {
        let root = std::env::temp_dir().join(format!("netdev-{}", std::process::id()));
        let make = |name: &str, files: &[(&str, &str)]| {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            for (f, text) in files {
                fs::write(dir.join(f), text).unwrap();
            }
            class(&dir)
        };
        assert_eq!(make("eth0", &[("type", "1\n")]), Kind::Ethernet);
        assert_eq!(
            make("wlan0", &[("type", "1\n"), ("uevent", "DEVTYPE=wlan\n")]),
            Kind::WiFi
        );
        assert_eq!(
            make(
                "wg0",
                &[("type", "65534\n"), ("uevent", "DEVTYPE=wireguard\n")]
            ),
            Kind::Vpn
        );
        assert_eq!(
            make("tun0", &[("type", "65534\n"), ("tun_flags", "0x1002\n")]),
            Kind::Vpn
        );
        assert_eq!(
            make("wwan0", &[("type", "1\n"), ("uevent", "DEVTYPE=wwan\n")]),
            Kind::Cellular
        );
        assert_eq!(make("ppp0", &[("type", "512\n")]), Kind::Other);
        fs::remove_dir_all(&root).unwrap();
    }
}
