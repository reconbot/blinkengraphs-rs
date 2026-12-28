//! macOS's half of the Transport, with no root (ADR 0007).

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
    hash::{BuildHasher, RandomState},
    io::{self, ErrorKind},
    mem::zeroed,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    os::fd::{AsRawFd, RawFd},
    time::{Duration, Instant},
};

/// The first server in resolv.conf, which macOS keeps for the default route's network.
pub fn system_resolver() -> Option<IpAddr> {
    nameserver(&fs::read_to_string("/etc/resolv.conf").ok()?)
}

/// Sends a socket's traffic out `via`'s interface.
pub(crate) fn leave_from<'s>(
    socket: impl Into<SockRef<'s>>,
    via: Option<&Link>,
    to: IpAddr,
) -> io::Result<()> {
    let index = via.filter(|_| !to.is_loopback()).map(|l| l.index_v4);
    bind_to(socket.into(), index, to.is_ipv6())
}

pub(crate) fn bind_to(socket: SockRef<'_>, index: Option<u32>, v6: bool) -> io::Result<()> {
    let index = index.and_then(NonZeroU32::new);
    if v6 {
        socket.bind_device_by_index_v6(index)
    } else {
        socket.bind_device_by_index_v4(index)
    }
}

/// Any user may send an echo on a datagram ICMP socket. It hears every ICMP message that reaches
/// this Mac: other programs' answers, and routers' errors about any packet.
/// https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/ip_icmp.c
fn icmp_socket(v6: bool) -> io::Result<Socket> {
    let (domain, protocol) = if v6 {
        (Domain::IPV6, Protocol::ICMPV6)
    } else {
        (Domain::IPV4, Protocol::ICMPV4)
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(protocol))?;
    if v6 {
        set(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVHOPLIMIT,
            1i32,
        );
    }
    Ok(socket)
}

const PAYLOAD: usize = 32;

/// An echo request. macOS fills in ICMPv6's checksum, not ICMP's.
fn request(v6: bool, id: u16, sequence: u16) -> Vec<u8> {
    let mut b = vec![if v6 { 128 } else { 8 }, 0, 0, 0];
    b.extend(id.to_be_bytes());
    b.extend(sequence.to_be_bytes());
    b.resize(b.len() + PAYLOAD, 0);
    if !v6 {
        let sum = checksum(&b);
        b[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    b
}

/// https://www.rfc-editor.org/rfc/rfc1071, for an even number of bytes.
fn checksum(b: &[u8]) -> u16 {
    let mut sum: u32 = b
        .as_chunks()
        .0
        .iter()
        .map(|w| u32::from(u16::from_be_bytes(*w)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Every `(destination, ttl)` echo at once: one socket per IP version, told apart by sequence
/// number.
pub fn echo(
    via: Option<&Link>,
    requests: &[(IpAddr, u8)],
    timeout: Duration,
) -> Option<Vec<Sent<Echo>>> {
    let mut out = vec![Sent::Lost; requests.len()];
    let mut sent_at = vec![None; requests.len()];
    // Tells this batch's answers from those of other programs and earlier batches.
    let id = RandomState::new().hash_one(0u8) as u16;
    let mut sockets = Vec::new();
    for v6 in [false, true] {
        if requests.iter().any(|(a, _)| a.is_ipv6() == v6)
            && let Ok(s) = icmp_socket(v6)
        {
            sockets.push((v6, s));
        }
    }
    for (v6, socket) in &sockets {
        for (i, (to, ttl)) in requests.iter().enumerate() {
            if to.is_ipv6() != *v6 || leave_from(socket, via, *to).is_err() {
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
            let to = SockAddr::from(SocketAddr::new(*to, 0));
            sent_at[i] = Some(Instant::now());
            if let Err(e) = socket.send_to(&request(*v6, id, i as u16), &to) {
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
            while let Some(m) = receive(socket.as_raw_fd(), *v6) {
                let Some(a) = Answer::read(*v6, &m.data) else {
                    continue;
                };
                let ours = match a.about {
                    Some(protocol) => protocol == if *v6 { 58 } else { 1 },
                    None => true,
                } && a.header[4..6] == id.to_be_bytes();
                let i = usize::from(u16::from_be_bytes([a.header[6], a.header[7]]));
                if !ours {
                    continue;
                }
                let Some(at) = sent_at.get_mut(i).and_then(Option::take) else {
                    continue;
                };
                waiting -= 1;
                out[i] = Sent::Reply(Echo {
                    from: m.from,
                    rtt: m.at.duration_since(at),
                    reached: a.status == 0,
                    status: a.status,
                    reply_ttl: m.ttl.filter(|_| a.status == 0),
                });
            }
        }
    }
    Some(out)
}

/// An ICMP message about something this Mac sent.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    /// 0 for an echo reply, or the IP Helper status of a router's error.
    status: u32,
    /// The protocol of the packet an error quotes.
    about: Option<u8>,
    /// Where that packet was going, IPv4 only.
    to: Option<Ipv4Addr>,
    /// The first 8 bytes of the reply, or of the packet an error quotes, after its IP header.
    header: [u8; 8],
}

impl Answer {
    fn read(v6: bool, icmp: &[u8]) -> Option<Self> {
        let (kind, code) = (*icmp.first()?, *icmp.get(1)?);
        if kind == if v6 { 129 } else { 0 } {
            return Some(Self {
                status: 0,
                about: None,
                to: None,
                header: icmp.get(..8)?.try_into().ok()?,
            });
        }
        let error = if v6 {
            matches!(kind, 1..=4)
        } else {
            matches!(kind, 3 | 11 | 12)
        };
        if !error {
            return None;
        }
        let quoted = icmp.get(8..)?;
        let (about, to, at) = if v6 {
            (*quoted.get(6)?, None, 40)
        } else {
            let to: [u8; 4] = quoted.get(16..20)?.try_into().ok()?;
            (*quoted.get(9)?, Some(to.into()), header_length(quoted)?)
        };
        Some(Self {
            status: status(v6, kind, code),
            about: Some(about),
            to,
            header: quoted.get(at..at + 8)?.try_into().ok()?,
        })
    }
}

fn header_length(ipv4: &[u8]) -> Option<usize> {
    Some(usize::from(ipv4.first()? & 0xf) * 4)
}

struct Message {
    /// From the ICMP header on.
    data: Vec<u8>,
    from: IpAddr,
    ttl: Option<u8>,
    at: Instant,
}

/// The next message waiting on an ICMP socket, never waiting for one.
fn receive(fd: RawFd, v6: bool) -> Option<Message> {
    let mut data = [0u8; 1500];
    // u64 for cmsghdr's alignment.
    let mut control = [0u64; 16];
    let mut from: libc::sockaddr_storage = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = (&raw mut from).cast();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    let at = Instant::now();
    let mut data = data[..usize::try_from(n).ok()?].to_vec();
    let mut ttl = None;
    if v6 {
        let mut c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while let Some(h) = unsafe { c.as_ref() } {
            if (h.cmsg_level, h.cmsg_type) == (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) {
                let hops = unsafe { libc::CMSG_DATA(c).cast::<i32>().read_unaligned() };
                ttl = u8::try_from(hops).ok();
            }
            c = unsafe { libc::CMSG_NXTHDR(&msg, c) };
        }
    } else {
        // An IPv4 one arrives with its IP header.
        ttl = data.get(8).copied();
        let header = header_length(&data).unwrap_or(0).min(data.len());
        data.drain(..header);
    }
    Some(Message {
        data,
        from: unsafe { socket_ip(&raw const from) }?,
        ttl,
        at,
    })
}

/// TTL-limited connects. macOS gives a TCP socket no word of a router's answer, but an ICMP
/// socket hears it, and the packet it quotes names the port it left from.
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
    let Ok(icmp) = icmp_socket(false) else {
        return hops;
    };
    let open = |ttl: u8| -> io::Result<Socket> {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        leave_from(&s, via, ip.into())?;
        s.set_ttl_v4(u32::from(ttl))?;
        s.set_nonblocking(true)?;
        Ok(s)
    };
    let mut waiting: Vec<(usize, Socket, Instant)> = Vec::new();
    for (i, hop) in hops.iter_mut().enumerate() {
        let Ok(s) = open(hop.ttl) else { continue };
        let start = Instant::now();
        match s.connect(&to) {
            Ok(()) => (hop.addr, hop.reached) = (Some(ip.into()), true),
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => waiting.push((i, s, start)),
            // The loopback refuses at once.
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                (hop.addr, hop.reached) = (Some(ip.into()), true);
            }
            Err(_) => {}
        }
    }
    let deadline = Instant::now() + timeout;
    while !waiting.is_empty() {
        let mut fds = vec![(icmp.as_raw_fd(), libc::POLLIN)];
        fds.extend(
            waiting
                .iter()
                .map(|(_, s, _)| (s.as_raw_fd(), libc::POLLOUT)),
        );
        let ready = poll(&fds, deadline);
        if ready.is_empty() {
            break;
        }
        while let Some(m) = receive(icmp.as_raw_fd(), false) {
            let Some(a) = Answer::read(false, &m.data) else {
                continue;
            };
            if a.about != Some(6) || a.to != Some(ip) || a.header[2..4] != port.to_be_bytes() {
                continue;
            }
            let left = u16::from_be_bytes([a.header[0], a.header[1]]);
            waiting.retain(|(i, s, start)| {
                let ours = s
                    .local_addr()
                    .ok()
                    .and_then(|l| l.as_socket())
                    .is_some_and(|l| l.port() == left);
                if ours {
                    hops[*i].addr = Some(m.from);
                    hops[*i].rtt_ms = Some(crate::net::ms(m.at.duration_since(*start)));
                }
                !ours
            });
        }
        waiting.retain(|(i, s, start)| {
            if !ready.contains(&s.as_raw_fd()) {
                return true;
            }
            let rtt = Some(crate::net::ms(start.elapsed()));
            let refused = |e: io::Error| e.kind() == ErrorKind::ConnectionRefused;
            if s.take_error().is_ok_and(|e| e.is_none_or(refused)) {
                let hop = &mut hops[*i];
                (hop.addr, hop.rtt_ms, hop.reached) = (Some(ip.into()), rtt, true);
            }
            false
        });
    }
    hops
}
