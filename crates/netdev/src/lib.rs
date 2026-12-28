//! Network interfaces and routes, asked of the kernel without root: over rtnetlink on Linux, over
//! a routing socket on macOS. Empty on Windows, whose IP Helper `probe` and `collect` ask.
#![cfg(unix)]

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "linux")]
mod sysfs;

use std::{
    ffi::CStr,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[cfg(target_os = "macos")]
use macos::kind;
#[cfg(target_os = "macos")]
pub use macos::{neighbor, route};
#[cfg(target_os = "linux")]
pub use netlink::{neighbor, route};
#[cfg(target_os = "linux")]
use sysfs::kind;

/// How the kernel would send to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// The interface it leaves from.
    pub index: u32,
    /// The router it goes to, or `None` where the address is on the interface's own network.
    pub gateway: Option<IpAddr>,
}

/// What the default route is looked up for, as on Windows.
pub const INTERNET_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
pub const INTERNET_V6: IpAddr =
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ethernet,
    WiFi,
    Vpn,
    Cellular,
    Other,
}

/// An interface that is up, other than loopback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub kind: Kind,
    pub addrs: Vec<IpAddr>,
}

/// A number for an interface that survives a restart, which its index does not: FNV-1a of its
/// name. History keys a Link by it, as it does by the NET_LUID on Windows.
pub fn id(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// https://man7.org/linux/man-pages/man3/getifaddrs.3.html
pub fn interfaces() -> Vec<Interface> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut out: Vec<Interface> = Vec::new();
    let mut next = list;
    while let Some(a) = unsafe { next.as_ref() } {
        next = a.ifa_next;
        let up = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
        if a.ifa_flags & up != up || a.ifa_flags & libc::IFF_LOOPBACK as u32 != 0 {
            continue;
        }
        let c = unsafe { CStr::from_ptr(a.ifa_name) };
        let name = c.to_string_lossy().into_owned();
        let i = out.iter().position(|i| i.name == name).unwrap_or_else(|| {
            out.push(Interface {
                index: unsafe { libc::if_nametoindex(a.ifa_name) },
                kind: kind(&name),
                name,
                addrs: Vec::new(),
            });
            out.len() - 1
        });
        out[i].addrs.extend(unsafe { ip(a.ifa_addr) });
    }
    unsafe { libc::freeifaddrs(list) };
    // macOS keeps tunnels and radios of its own up, with no address beyond the link.
    out.retain(|i| {
        i.index != 0 && (cfg!(target_os = "linux") || i.addrs.iter().any(|a| !link_local(*a)))
    });
    out
}

/// The interface with this index, up or not.
pub fn name(index: u32) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

/// The interface that carries the default route, IPv4's before IPv6's.
pub fn default_interface() -> Option<u32> {
    [INTERNET_V4, INTERNET_V6]
        .into_iter()
        .find_map(|to| route(to, None))
        .map(|r| r.index)
}

pub(crate) fn link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    }
}

/// # Safety
/// `sa` is null or a socket address of the size its family has.
unsafe fn ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    match i32::from(unsafe { sa.as_ref() }?.sa_family) {
        libc::AF_INET => {
            let a = unsafe { sa.cast::<libc::sockaddr_in>().read_unaligned() };
            Some(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()).into())
        }
        libc::AF_INET6 => {
            let a = unsafe { sa.cast::<libc::sockaddr_in6>().read_unaligned() };
            Some(Ipv6Addr::from(a.sin6_addr.s6_addr).into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_follows_the_name() {
        assert_eq!(id("eth0"), id("eth0"));
        assert_ne!(id("eth0"), id("eth1"));
    }

    #[test]
    fn loopback_routes_to_itself() {
        let r = route("127.0.0.1".parse().unwrap(), None).unwrap();
        assert_eq!(
            name(r.index).as_deref(),
            Some(if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            })
        );
        assert_eq!(r.gateway, None);
    }
}
