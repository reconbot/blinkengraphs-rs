//! What Linux and macOS share: the Links, and small wrappers over BSD sockets and the C library.

use model::{Link, LinkId, LinkKind};
use socket2::{SockAddr, SockRef};
use std::{
    collections::HashMap,
    ffi::CStr,
    io::{self, ErrorKind},
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::RawFd,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

/// Every interface that is up and can reach beyond itself: it has a Gateway, or it carries a
/// default route on-link, as a VPN may.
pub fn links() -> Vec<Link> {
    let default = [netdev::INTERNET_V4, netdev::INTERNET_V6].map(|to| netdev::route(to, None));
    netdev::interfaces()
        .into_iter()
        .filter_map(|i| {
            let gateway = [netdev::INTERNET_V4, netdev::INTERNET_V6]
                .into_iter()
                .find_map(|to| netdev::route(to, Some(i.index))?.gateway)
                .filter(|_| i.kind != netdev::Kind::Cellular);
            let default_route = default.iter().flatten().any(|r| r.index == i.index);
            if gateway.is_none() && !default_route {
                return None;
            }
            Some(Link {
                id: LinkId {
                    luid: netdev::id(&i.name),
                    gateway,
                    gateway_mac: gateway.and_then(|g| gateway_mac(i.index, g)),
                },
                alias: i.name,
                kind: match i.kind {
                    netdev::Kind::Ethernet => LinkKind::Ethernet,
                    netdev::Kind::WiFi => LinkKind::WiFi,
                    netdev::Kind::Vpn => LinkKind::Vpn,
                    netdev::Kind::Cellular => LinkKind::Cellular,
                    netdev::Kind::Other => LinkKind::Other,
                },
                index_v4: i.index,
                index_v6: i.index,
                source_v4: i.addrs.iter().find_map(|a| match a {
                    IpAddr::V4(a) if !a.is_link_local() => Some(*a),
                    _ => None,
                }),
                source_v6: i.addrs.iter().find_map(|a| match a {
                    IpAddr::V6(a) if !a.is_unicast_link_local() => Some(*a),
                    _ => None,
                }),
                default_route,
            })
        })
        .collect()
}

/// The Gateway's MAC address, asking for it when the neighbor table has none. Once read it is
/// kept for the process, so an entry that ages out doesn't rename the Link (spec
/// `rules/history.md`, Links).
fn gateway_mac(index: u32, gateway: IpAddr) -> Option<[u8; 6]> {
    /// MAC by (interface index, Gateway).
    type Seen = Mutex<HashMap<(u32, IpAddr), [u8; 6]>>;
    static SEEN: OnceLock<Seen> = OnceLock::new();
    let seen = SEEN.get_or_init(Default::default);
    if let Some(mac) = seen.lock().unwrap().get(&(index, gateway)) {
        return Some(*mac);
    }
    let mac = netdev::neighbor(index, gateway).or_else(|| {
        // Any packet makes the kernel resolve it; this one goes to the discard port.
        let any: IpAddr = match gateway {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let socket = UdpSocket::bind((any, 0)).ok()?;
        crate::os::bind_to(SockRef::from(&socket), Some(index), gateway.is_ipv6()).ok()?;
        socket.send_to(&[], (gateway, 9)).ok()?;
        (0..10).find_map(|_| {
            std::thread::sleep(Duration::from_millis(10));
            netdev::neighbor(index, gateway)
        })
    })?;
    seen.lock().unwrap().insert((index, gateway), mac);
    Some(mac)
}

/// A resolver on this machine, such as dnsmasq, is on no Link but answers for the one in use.
pub fn routes(link: &Link, to: IpAddr) -> bool {
    to.is_loopback() || netdev::route(to, Some(link.index_v4)).is_some()
}

pub fn family_up(v6: bool) -> bool {
    let to = if v6 {
        netdev::INTERNET_V6
    } else {
        netdev::INTERNET_V4
    };
    netdev::route(to, None).is_some()
}

pub fn gateway() -> Option<IpAddr> {
    let r = netdev::route(netdev::INTERNET_V4, None)?;
    // A cellular Link has no Gateway, whatever next hop its route names.
    let cellular = netdev::interfaces()
        .iter()
        .any(|i| i.index == r.index && i.kind == netdev::Kind::Cellular);
    r.gateway.filter(|_| !cellular)
}

/// The first server a resolv.conf lists.
pub(crate) fn nameserver(resolv_conf: &str) -> Option<IpAddr> {
    resolv_conf.lines().find_map(|l| {
        let mut words = l.split_whitespace();
        // A link-local server's `%eth0` zone doesn't fit an IpAddr; the next one is used.
        (words.next() == Some("nameserver")).then(|| words.next()?.parse().ok())?
    })
}

/// The PTR name for `addr`, or `None` when it has none.
/// https://man7.org/linux/man-pages/man3/getnameinfo.3.html
pub fn reverse_dns(addr: IpAddr) -> Option<String> {
    let sa = SockAddr::from(SocketAddr::new(addr, 0));
    let mut host = [0 as libc::c_char; libc::NI_MAXHOST as usize];
    let rc = unsafe {
        libc::getnameinfo(
            sa.as_ptr().cast(),
            sa.len(),
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    (rc == 0).then(|| {
        unsafe { CStr::from_ptr(host.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    })
}

pub(crate) fn set<T>(fd: RawFd, level: i32, name: i32, value: T) -> bool {
    let len = size_of::<T>() as libc::socklen_t;
    unsafe { libc::setsockopt(fd, level, name, (&raw const value).cast(), len) == 0 }
}

/// The descriptors with one of their events, or an error, before `deadline`.
pub(crate) fn poll(fds: &[(RawFd, i16)], deadline: Instant) -> Vec<RawFd> {
    let mut list: Vec<libc::pollfd> = fds
        .iter()
        .map(|&(fd, events)| libc::pollfd {
            fd,
            events,
            revents: 0,
        })
        .collect();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        // Rounded up, so the last fraction of a millisecond isn't spent spinning.
        let ms = left.as_micros().div_ceil(1000) as i32;
        let n = unsafe { libc::poll(list.as_mut_ptr(), list.len() as libc::nfds_t, ms) };
        if n > 0 {
            return list
                .iter()
                .filter(|p| p.revents != 0)
                .map(|p| p.fd)
                .collect();
        }
        let interrupted = n < 0 && io::Error::last_os_error().kind() == ErrorKind::Interrupted;
        if !interrupted {
            return Vec::new();
        }
    }
}

/// # Safety
/// `sa` points to a socket address as long as its family's.
pub(crate) unsafe fn socket_ip(sa: *const libc::sockaddr_storage) -> Option<IpAddr> {
    // By its field: macOS puts the length before the family.
    let family = unsafe { (&raw const (*sa.cast::<libc::sockaddr>()).sa_family).read_unaligned() };
    match i32::from(family) {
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

/// An ICMP error's type and code as the IP Helper status `icmp_status` names, so a log reads
/// the same on every platform.
/// https://www.iana.org/assignments/icmp-parameters, https://www.iana.org/assignments/icmpv6-parameters
pub(crate) fn status(v6: bool, kind: u8, code: u8) -> u32 {
    match (v6, kind, code) {
        (false, 11, 0) | (true, 3, 0) => 11013,
        (false, 11, _) | (true, 3, _) => 11014,
        (false, 3, 0) | (true, 1, 0) => 11002,
        (false, 3, 1) | (true, 1, 3) => 11003,
        (false, 3, 2) => 11004,
        (false, 3, 3) | (true, 1, 4) => 11005,
        (false, 3, 4) | (true, 2, _) => 11009,
        (false, 12, _) | (true, 4, _) => 11015,
        (true, 1, 2) => 11045,
        _ => 11040,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::{echo, tcp_trace};
    use std::net::TcpListener;

    const T: Duration = Duration::from_secs(2);

    #[test]
    fn icmp_errors_get_the_names_the_log_uses() {
        let name = |v6, kind, code| crate::icmp_status(status(v6, kind, code));
        assert_eq!(name(false, 11, 0), "ttl_expired");
        assert_eq!(name(true, 3, 0), "ttl_expired");
        assert_eq!(name(false, 3, 1), "dest_host_unreachable");
        assert_eq!(name(true, 1, 3), "dest_host_unreachable");
        assert_eq!(name(false, 3, 13), "dest_unreachable");
    }

    #[test]
    fn the_resolver_is_the_first_server_that_parses() {
        let text = "# nameserver 192.0.2.9\nsearch lan\nnameserver fe80::1%eth0\nnameserver 192.0.2.53\nnameserver 192.0.2.54\n";
        assert_eq!(nameserver(text), Some("192.0.2.53".parse().unwrap()));
        assert_eq!(nameserver("search lan\n"), None);
    }

    /// Skipped where `ping_group_range` leaves this user out, as in some containers.
    #[test]
    fn loopback_answers_a_batch() {
        if crate::icmp_blocked().is_some() {
            return;
        }
        let to: IpAddr = Ipv4Addr::LOCALHOST.into();
        let got = echo(None, &[(to, 64), (to, 1)], T).unwrap();
        for e in got {
            let e = e.reply().expect("a reply");
            assert!(e.reached && e.from == to && e.rtt < T);
            assert_eq!(e.reply_ttl, Some(64));
        }
    }

    /// Skipped where the kernel has no IPv6 or this user may not ping.
    #[test]
    fn ipv6_loopback_answers() {
        let to: IpAddr = Ipv6Addr::LOCALHOST.into();
        if crate::icmp_blocked().is_some() || UdpSocket::bind((to, 0)).is_err() {
            return;
        }
        let e = echo(None, &[(to, 64)], T).unwrap()[0]
            .reply()
            .expect("a reply");
        assert!(e.reached && e.from == to);
        assert_eq!(e.reply_ttl, Some(64));
    }

    #[test]
    fn a_tcp_trace_reaches_a_listener_and_a_closed_port() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let hops = tcp_trace(None, Ipv4Addr::LOCALHOST, port, 2, T);
        assert!(hops.iter().all(|h| h.reached), "{hops:?}");
        drop(l);
        let hops = tcp_trace(None, Ipv4Addr::LOCALHOST, port, 1, T);
        assert!(hops[0].reached, "a reset is an answer: {hops:?}");
    }
}
