//! One question, one answer: `RTM_GET` over a routing socket, which needs no root.
//! https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/rtsock.c

use crate::{Kind, Route, link_local};
use std::{
    ffi::CString,
    mem::{size_of, zeroed},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::atomic::{AtomicI32, Ordering},
};

// net/route.h, which libc leaves out.
const RTM_GET: u8 = 4;
const RTA_DST: i32 = 1;
const RTF_UP: i32 = 1;
const RTF_GATEWAY: i32 = 2;

/// A route as the kernel reports it: where it goes, before what that means.
struct Entry {
    index: u32,
    flags: i32,
    gateway: Vec<u8>,
}

/// The route to `to` through interface `via` or whichever is best.
pub fn route(to: IpAddr, via: Option<u32>) -> Option<Route> {
    let e = ask(to, via)?;
    if e.flags & RTF_UP == 0 || via.is_some_and(|v| v != e.index) {
        return None;
    }
    // macOS gives its own tunnels a default route with no address to send from, so a Mac without
    // IPv6 still has routes for it.
    let sends = to.is_loopback()
        || link_local(to)
        || crate::interfaces().iter().any(|i| {
            i.index == e.index
                && i.addrs
                    .iter()
                    .any(|a| a.is_ipv6() == to.is_ipv6() && !link_local(*a))
        });
    sends.then(|| Route {
        index: e.index,
        gateway: (e.flags & RTF_GATEWAY != 0)
            .then(|| addr(&e.gateway))
            .flatten(),
    })
}

/// The MAC address of `addr` on interface `index`, when the kernel has resolved it: the link
/// address its host route goes to.
pub fn neighbor(index: u32, addr: IpAddr) -> Option<[u8; 6]> {
    let e = ask(addr, Some(index))?;
    (e.index == index && e.flags & libc::RTF_LLINFO != 0)
        .then(|| mac(&e.gateway))
        .flatten()
}

fn ask(to: IpAddr, via: Option<u32>) -> Option<Entry> {
    static SEQUENCE: AtomicI32 = AtomicI32::new(1);
    const HEADER: usize = size_of::<libc::rt_msghdr>();
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let dst = sockaddr(to, via);
    let mut h: libc::rt_msghdr = unsafe { zeroed() };
    h.rtm_msglen = (HEADER + dst.len()) as u16;
    h.rtm_version = libc::RTM_VERSION as u8;
    h.rtm_type = RTM_GET;
    h.rtm_addrs = RTA_DST;
    h.rtm_seq = seq;
    if let Some(i) = via {
        h.rtm_flags = libc::RTF_IFSCOPE;
        h.rtm_index = u16::try_from(i).ok()?;
    }
    let mut message =
        unsafe { std::slice::from_raw_parts((&raw const h).cast::<u8>(), HEADER) }.to_vec();
    message.extend(dst);

    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // The kernel answers before write returns; the timeout only bounds a broken one.
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    // It fails with ESRCH when there is no route.
    let sent = unsafe { libc::write(fd.as_raw_fd(), message.as_ptr().cast(), message.len()) };
    if usize::try_from(sent) != Ok(message.len()) {
        return None;
    }
    let mut buf = [0u8; 2048];
    // Every routing socket hears every change and every other program's answers.
    for _ in 0..64 {
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        let b = &buf[..usize::try_from(n).ok()?];
        if b.len() < HEADER {
            continue;
        }
        let h = unsafe { b.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
        let ours = h.rtm_type == RTM_GET
            && h.rtm_seq == seq
            && h.rtm_pid == std::process::id() as libc::pid_t;
        if ours {
            return (h.rtm_errno == 0).then(|| Entry {
                index: u32::from(h.rtm_index),
                flags: h.rtm_flags,
                gateway: gateway(h.rtm_addrs, &b[HEADER..]),
            });
        }
    }
    None
}

/// The second of the socket addresses a message lists, each padded to 4 bytes.
fn gateway(addrs: i32, body: &[u8]) -> Vec<u8> {
    // The destination, then the Gateway: the lowest two bits.
    if addrs & 0b11 != 0b11 {
        return Vec::new();
    }
    let len = |b: &[u8]| b.first().map_or(0, |l| usize::from(*l));
    let first = len(body).max(1).next_multiple_of(4);
    let rest = body.get(first..).unwrap_or_default();
    rest.get(..len(rest)).unwrap_or_default().to_vec()
}

/// A `sockaddr_in` or `sockaddr_in6`: length, family, port, then the address.
fn sockaddr(a: IpAddr, via: Option<u32>) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => {
            let mut b = vec![16, libc::AF_INET as u8, 0, 0];
            b.extend(a.octets());
            b.resize(16, 0);
            b
        }
        IpAddr::V6(a) => {
            let mut b = vec![28, libc::AF_INET6 as u8, 0, 0, 0, 0, 0, 0];
            let mut octets = a.octets();
            // The kernel keeps a link-local address's interface inside the address.
            if a.is_unicast_link_local() {
                octets[2..4].copy_from_slice(&(via.unwrap_or(0) as u16).to_be_bytes());
            }
            b.extend(octets);
            b.resize(28, 0);
            b
        }
    }
}

fn addr(sa: &[u8]) -> Option<IpAddr> {
    match i32::from(*sa.get(1)?) {
        libc::AF_INET => {
            let b: [u8; 4] = sa.get(4..8)?.try_into().ok()?;
            Some(Ipv4Addr::from(b).into())
        }
        libc::AF_INET6 => {
            let mut b: [u8; 16] = sa.get(8..24)?.try_into().ok()?;
            if Ipv6Addr::from(b).is_unicast_link_local() {
                b[2..4].fill(0);
            }
            Some(Ipv6Addr::from(b).into())
        }
        _ => None,
    }
}

/// From a `sockaddr_dl`: 8 bytes, the interface's name, then its link address.
fn mac(sa: &[u8]) -> Option<[u8; 6]> {
    if i32::from(*sa.get(1)?) != libc::AF_LINK || *sa.get(6)? != 6 {
        return None;
    }
    let at = 8 + usize::from(*sa.get(5)?);
    sa.get(at..at + 6)?.try_into().ok().filter(|m| *m != [0; 6])
}

/// `struct ifmediareq` from net/if.h, packed to 4 bytes there.
#[repr(C, packed(4))]
struct Media {
    name: [libc::c_char; libc::IFNAMSIZ],
    current: i32,
    mask: i32,
    status: i32,
    active: i32,
    count: i32,
    list: *mut i32,
}

/// Tunnels go by name; the rest by the medium the driver names. An iPhone's USB tether is
/// Ethernet here, as it is to macOS.
pub(crate) fn kind(name: &str) -> Kind {
    // _IOWR('i', 56, struct ifmediareq)
    const SIOCGIFMEDIA: libc::c_ulong = 0xc02c_6938;
    const IFM_NMASK: i32 = 0xe0;
    const IFM_ETHER: i32 = 0x20;
    const IFM_IEEE80211: i32 = 0x80;
    if ["utun", "ipsec", "ppp", "tun", "tap"]
        .iter()
        .any(|p| name.starts_with(p))
    {
        return Kind::Vpn;
    }
    let Ok(c) = CString::new(name) else {
        return Kind::Other;
    };
    let mut media: Media = unsafe { zeroed() };
    for (to, from) in media.name.iter_mut().zip(c.as_bytes()) {
        *to = *from as libc::c_char;
    }
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Kind::Other;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGIFMEDIA, &raw mut media) } != 0 {
        return Kind::Other;
    }
    match media.current & IFM_NMASK {
        IFM_ETHER => Kind::Ethernet,
        IFM_IEEE80211 => Kind::WiFi,
        _ => Kind::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_media_request_is_the_size_its_number_says() {
        assert_eq!(size_of::<Media>(), 0x2c);
    }

    #[test]
    fn a_link_local_gateway_loses_its_interface() {
        let mut sa = sockaddr("fe80::1".parse().unwrap(), Some(7));
        assert_eq!(sa[10..12], [0, 7]);
        assert_eq!(addr(&sa), Some("fe80::1".parse().unwrap()));
        sa.truncate(10);
        assert_eq!(addr(&sa), None);
    }

    #[test]
    fn a_mac_follows_the_interface_name() {
        let sa = [
            20, 18, 4, 0, 6, 3, 6, 0, b'e', b'n', b'0', 2, 0, 0, 0, 0, 9, 0, 0, 0,
        ];
        assert_eq!(mac(&sa), Some([2, 0, 0, 0, 0, 9]));
        assert_eq!(mac(&sa[..12]), None);
    }

    /// Every machine that runs the tests has a network.
    #[test]
    fn the_default_route_has_an_interface() {
        let r = route(crate::INTERNET_V4, None).unwrap();
        let i = crate::interfaces();
        assert!(i.iter().any(|i| i.index == r.index), "{r:?} {i:?}");
        assert_eq!(route(crate::INTERNET_V4, Some(r.index)), Some(r));
    }
}
