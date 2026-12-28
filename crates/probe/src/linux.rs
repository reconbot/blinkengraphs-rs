//! Linux's half of the Transport, with no root and no capabilities (ADR 0003).

pub use crate::{
    https::{http, https_get},
    unix::{family_up, gateway, links, reverse_dns, routes},
};
use crate::{
    trace::Hop,
    transport::{Echo, Sent},
    unix::{nameserver, poll, set, socket_ip, status},
};
use model::Link;
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::{
    fs,
    io::{self, ErrorKind},
    mem::{size_of, zeroed},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, RawFd},
    time::{Duration, Instant},
};

/// The first server in resolv.conf. systemd-resolved lists only its own stub there and the
/// network's servers in a file of its own, which is what `dns://system` measures.
/// https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html
pub fn system_resolver() -> Option<IpAddr> {
    let first = |path: &str| nameserver(&fs::read_to_string(path).ok()?);
    let stub = |a: &IpAddr| *a == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));
    match first("/etc/resolv.conf") {
        Some(a) if stub(&a) => first("/run/systemd/resolve/resolv.conf").or(Some(a)),
        other => other,
    }
}

/// Sends a socket's traffic out `via`'s interface.
pub(crate) fn leave_from<'s>(
    socket: impl Into<SockRef<'s>>,
    via: Option<&Link>,
    to: IpAddr,
) -> io::Result<()> {
    let index = via.filter(|_| !to.is_loopback()).map(|l| l.index_v4);
    match bind_to(socket.into(), index, to.is_ipv6()) {
        // Before Linux 5.7 only root may bind; the default route's Link is where it goes anyway.
        Err(e)
            if e.kind() == ErrorKind::PermissionDenied && via.is_some_and(|l| l.default_route) =>
        {
            Ok(())
        }
        r => r,
    }
}

pub(crate) fn bind_to(socket: SockRef<'_>, index: Option<u32>, _v6: bool) -> io::Result<()> {
    let Some(index) = index else { return Ok(()) };
    let name = netdev::name(index).ok_or(ErrorKind::NotFound)?;
    socket.bind_device(Some(name.as_bytes()))
}

/// Echo requests need no root where `net.ipv4.ping_group_range` includes one of the user's
/// groups, as systemd sets it for everyone. It covers IPv6 too.
/// https://man7.org/linux/man-pages/man7/icmp.7.html
fn ping_socket(v6: bool) -> io::Result<Socket> {
    let (domain, protocol) = if v6 {
        (Domain::IPV6, Protocol::ICMPV6)
    } else {
        (Domain::IPV4, Protocol::ICMPV4)
    };
    Socket::new(domain, Type::DGRAM, Some(protocol))
}

/// Whether this user may send an echo request.
pub fn may_ping() -> bool {
    ping_socket(false).is_ok()
}

const ECHO_HEADER: usize = 8;
const PAYLOAD: usize = 32;

/// Every `(destination, ttl)` echo at once, or `None` where this user may not ping. One socket
/// per IP version carries them all, told apart by sequence number; routers' answers come back
/// on its error queue.
pub fn echo(
    via: Option<&Link>,
    requests: &[(IpAddr, u8)],
    timeout: Duration,
) -> Option<Vec<Sent<Echo>>> {
    let mut out = vec![Sent::Lost; requests.len()];
    let mut sent_at = vec![None; requests.len()];
    // A late reply to an earlier batch can reach a socket that got the same id since.
    let token = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    let mut sockets = Vec::new();
    for v6 in [false, true] {
        if !requests.iter().any(|(a, _)| a.is_ipv6() == v6) {
            continue;
        }
        let socket = match ping_socket(v6) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return None,
            // No IPv6 in this kernel: nothing to send on.
            Err(_) => continue,
        };
        let fd = socket.as_raw_fd();
        let (level, errors, ttls) = if v6 {
            (libc::SOL_IPV6, libc::IPV6_RECVERR, libc::IPV6_RECVHOPLIMIT)
        } else {
            (libc::SOL_IP, libc::IP_RECVERR, libc::IP_RECVTTL)
        };
        set(fd, level, errors, 1i32);
        set(fd, level, ttls, 1i32);
        sockets.push((v6, socket));
    }
    for (v6, socket) in &sockets {
        for (i, (to, ttl)) in requests.iter().enumerate() {
            if to.is_ipv6() != *v6 {
                continue;
            }
            if leave_from(socket, via, *to).is_err() {
                continue;
            }
            let ttl_set = if *v6 {
                socket.set_unicast_hops_v6(u32::from(*ttl))
            } else {
                socket.set_ttl_v4(u32::from(*ttl))
            };
            if ttl_set.is_err() {
                continue;
            }
            let mut packet = [0u8; ECHO_HEADER + PAYLOAD];
            packet[0] = if *v6 { 128 } else { 8 };
            // The kernel fills in the id and the checksum.
            packet[6..8].copy_from_slice(&(i as u16).to_be_bytes());
            packet[8..16].copy_from_slice(&token.to_ne_bytes());
            let to = SockAddr::from(SocketAddr::new(*to, 0));
            // A router's answer to an earlier echo fails the next send once, unsent.
            let mut tries = 0;
            let result = loop {
                sent_at[i] = Some(Instant::now());
                match socket.send_to(&packet, &to) {
                    Err(e) if tries < 3 && e.kind() != ErrorKind::PermissionDenied => tries += 1,
                    r => break r,
                }
            };
            if let Err(e) = result {
                sent_at[i] = None;
                out[i] = crate::net::refused(&e);
            }
        }
    }

    let deadline = Instant::now() + timeout;
    let mut waiting = sent_at.iter().flatten().count();
    while waiting > 0 {
        let fds: Vec<_> = sockets
            .iter()
            .map(|(_, s)| (s.as_raw_fd(), libc::POLLIN))
            .collect();
        if poll(&fds, deadline).is_empty() {
            break;
        }
        for (v6, socket) in &sockets {
            while let Some(m) = answer(socket.as_raw_fd(), *v6, token) {
                let i = usize::from(m.sequence);
                let Some(at) = sent_at.get_mut(i).and_then(Option::take) else {
                    continue;
                };
                waiting -= 1;
                out[i] = Sent::Reply(Echo {
                    from: m.from,
                    rtt: m.at.duration_since(at),
                    reached: m.status == 0,
                    status: m.status,
                    reply_ttl: m.ttl,
                });
            }
        }
    }
    Some(out)
}

struct Answer {
    sequence: u16,
    from: IpAddr,
    /// 0, or the IP Helper status of a router's error.
    status: u32,
    ttl: Option<u8>,
    at: Instant,
}

/// The next answer waiting on a ping socket: an echo reply, or an error naming the echo it is
/// about.
fn answer(fd: RawFd, v6: bool, token: u64) -> Option<Answer> {
    loop {
        if let Some(m) = receive(fd, libc::MSG_ERRQUEUE) {
            let at = Instant::now();
            // The payload is the echo as it was sent, from its ICMP header on.
            if let (Some(e), Some(s)) = (m.error, m.data.get(6..8)) {
                return Some(Answer {
                    sequence: u16::from_be_bytes([s[0], s[1]]),
                    from: e.from?,
                    status: status(v6, e.kind, e.code),
                    ttl: None,
                    at,
                });
            }
            continue;
        }
        let m = match receive(fd, 0) {
            Some(m) => m,
            // An error queued since the first look also fails this read, once.
            None if io::Error::last_os_error().kind() != ErrorKind::WouldBlock => continue,
            None => return None,
        };
        let at = Instant::now();
        if m.data.get(8..16) != Some(&token.to_ne_bytes()) {
            continue;
        }
        return Some(Answer {
            sequence: u16::from_be_bytes([m.data[6], m.data[7]]),
            from: m.from?,
            status: 0,
            ttl: m.ttl,
            at,
        });
    }
}

struct SockError {
    from: Option<IpAddr>,
    kind: u8,
    code: u8,
}

struct Message {
    data: Vec<u8>,
    from: Option<IpAddr>,
    ttl: Option<u8>,
    error: Option<SockError>,
}

/// `recvmsg` with its control messages, never waiting.
/// https://man7.org/linux/man-pages/man7/ip.7.html (IP_RECVERR)
fn receive(fd: RawFd, flags: i32) -> Option<Message> {
    let mut data = [0u8; 256];
    // u64 for cmsghdr's alignment.
    let mut control = [0u64; 64];
    let mut from: libc::sockaddr_storage = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // Zeroed, not a literal: musl's msghdr has private padding.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = (&raw mut from).cast();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;
    let n = unsafe { libc::recvmsg(fd, &mut msg, flags | libc::MSG_DONTWAIT) };
    let n = usize::try_from(n).ok()?;
    let mut out = Message {
        data: data[..n].to_vec(),
        from: unsafe { socket_ip(&raw const from) },
        ttl: None,
        error: None,
    };
    let mut c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while let Some(h) = unsafe { c.as_ref() } {
        let body = unsafe { libc::CMSG_DATA(c) };
        match (h.cmsg_level, h.cmsg_type) {
            (libc::SOL_IP, libc::IP_TTL) | (libc::SOL_IPV6, libc::IPV6_HOPLIMIT) => {
                let ttl = unsafe { body.cast::<i32>().read_unaligned() };
                out.ttl = u8::try_from(ttl).ok();
            }
            (libc::SOL_IP, libc::IP_RECVERR) | (libc::SOL_IPV6, libc::IPV6_RECVERR) => {
                let e = unsafe { body.cast::<libc::sock_extended_err>().read_unaligned() };
                // The router's address follows the struct.
                let offender = unsafe { body.add(size_of::<libc::sock_extended_err>()) };
                out.error = Some(SockError {
                    from: unsafe { socket_ip(offender.cast()) },
                    kind: e.ee_type,
                    code: e.ee_code,
                });
            }
            _ => {}
        }
        c = unsafe { libc::CMSG_NXTHDR(&msg, c) };
    }
    Some(out)
}

/// TTL-limited connects, whose routers' answers come back on each socket's error queue.
/// https://man7.org/linux/man-pages/man7/tcp.7.html (IP_RECVERR)
pub fn tcp_trace(
    via: Option<&Link>,
    ip: Ipv4Addr,
    port: u16,
    max_ttl: u8,
    timeout: Duration,
) -> Vec<Hop> {
    let to = SockAddr::from(SocketAddr::from((ip, port)));
    let mut hops: Vec<Hop> = (1..=max_ttl)
        .map(|ttl| Hop {
            ttl,
            addr: None,
            rtt_ms: None,
            reached: false,
        })
        .collect();
    let open = |ttl: u8| -> io::Result<Socket> {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        leave_from(&s, via, ip.into())?;
        s.set_ttl_v4(u32::from(ttl))?;
        s.set_nonblocking(true)?;
        set(s.as_raw_fd(), libc::SOL_IP, libc::IP_RECVERR, 1i32);
        Ok(s)
    };
    let mut waiting: Vec<(usize, Socket, Instant)> = Vec::new();
    for (i, hop) in hops.iter_mut().enumerate() {
        let Ok(s) = open(hop.ttl) else { continue };
        let start = Instant::now();
        match s.connect(&to) {
            Ok(()) => (hop.addr, hop.reached) = (Some(ip.into()), true),
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => waiting.push((i, s, start)),
            Err(_) => {}
        }
    }
    let deadline = Instant::now() + timeout;
    while !waiting.is_empty() {
        let fds: Vec<_> = waiting
            .iter()
            .map(|(_, s, _)| (s.as_raw_fd(), libc::POLLOUT))
            .collect();
        let ready = poll(&fds, deadline);
        if ready.is_empty() {
            break;
        }
        waiting.retain(|(i, s, start)| {
            if !ready.contains(&s.as_raw_fd()) {
                return true;
            }
            let rtt = Some(crate::net::ms(start.elapsed()));
            let hop = &mut hops[*i];
            let router = receive(s.as_raw_fd(), libc::MSG_ERRQUEUE).and_then(|m| m.error?.from);
            let refused = |e: io::Error| e.kind() == ErrorKind::ConnectionRefused;
            if let Some(from) = router {
                (hop.addr, hop.rtt_ms) = (Some(from), rtt);
            } else if s.take_error().is_ok_and(|e| e.is_none_or(refused)) {
                (hop.addr, hop.rtt_ms, hop.reached) = (Some(ip.into()), rtt, true);
            }
            false
        });
    }
    hops
}
