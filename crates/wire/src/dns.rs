use crate::{ms, tcp};
use lookups::{
    Answer, Checks, Question, RecordType, Reply, Value,
    dns::whole::{self, SharedAsk, SharedExchange},
    resolvers::NameServer,
};
use probe::Transport;
use std::{
    collections::hash_map::RandomState,
    hash::BuildHasher,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

const PORT: u16 = 53;

/// A question to the system's resolver, with TXT sets read whole from the domain's own name
/// servers.
pub fn ask(name: &str, kind: RecordType) -> Answer {
    static ASK: LazyLock<SharedAsk> = LazyLock::new(|| Arc::new(system));
    static EXCHANGE: LazyLock<SharedExchange> = LazyLock::new(|| Arc::new(exchange));
    whole::answer(&ASK, &EXCHANGE, name, kind)
}

/// The system's own lookup finds addresses only, so its resolver is asked directly.
fn system(name: &str, kind: RecordType) -> Answer {
    let system = probe::SystemTransport::default();
    let Some(resolver) = system.lookup(&model::Target::SystemResolver, model::Family::Auto) else {
        return Answer::Failed;
    };
    let ends = Instant::now() + ms(Checks::get().timeouts_ms.resolver);
    let question = Question::recursive(name, kind);
    answer(resolve(&question, resolver, PORT, ends), kind)
}

fn answer(reply: Option<Reply>, kind: RecordType) -> Answer {
    match reply {
        // An alias alone leads nowhere.
        Some(r) if r.is_answer() && r.answers.iter().any(|a| a.kind == kind) => {
            Answer::Records(r.answers)
        }
        Some(r) if r.is_answer() => Answer::None,
        _ => Answer::Failed,
    }
}

/// By datagram, twice, since one that is lost isn't a dead resolver; then over TCP for an answer
/// that was cut.
fn resolve(question: &Question, to: IpAddr, port: u16, ends: Instant) -> Option<Reply> {
    let half = Instant::now() + tcp::left(ends) / 2;
    let to = SocketAddr::new(to, port);
    let reply = datagram(question, to, half).or_else(|| datagram(question, to, ends))?;
    if reply.truncated {
        stream(question, &to.ip().to_string(), port, ends)
    } else {
        Some(reply)
    }
}

/// Over TCP, where nothing is cut to fit a datagram.
pub fn exchange(host: &str, question: &Question) -> Option<Reply> {
    let ends = Instant::now() + ms(Checks::get().timeouts_ms.name_server);
    stream(question, host, PORT, ends)
}

/// Each message led by its length (RFC 1035 section 4.2.2).
fn stream(question: &Question, host: &str, port: u16, ends: Instant) -> Option<Reply> {
    let id = id();
    let message = question.message(id)?;
    let mut line = tcp::connect(host, port, ends).ok()?;
    let length = u16::try_from(message.len()).ok()?.to_be_bytes();
    line.write_all(&[&length, &message[..]].concat()).ok()?;
    let mut length = [0; 2];
    line.read_exact(&mut length).ok()?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
    line.read_exact(&mut reply).ok()?;
    Reply::read(&reply, id)
}

fn datagram(question: &Question, to: SocketAddr, ends: Instant) -> Option<Reply> {
    let id = id();
    let message = question.message(id)?;
    let any: IpAddr = if to.is_ipv4() {
        [0, 0, 0, 0].into()
    } else {
        [0u16; 8].into()
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect(to).ok()?;
    socket.send(&message).ok()?;
    let mut buffer = [0; 4096];
    loop {
        let left = tcp::left(ends);
        if left < Duration::from_millis(1) {
            return None;
        }
        socket.set_read_timeout(Some(left)).ok()?;
        let length = socket.recv(&mut buffer).ok()?;
        // Another's, or a forger's, unless it has this question's number.
        if let Some(reply) = Reply::read(&buffer[..length], id) {
            return Some(reply);
        }
    }
}

/// Hard to guess, so nobody off the path can answer first.
fn id() -> u16 {
    RandomState::new().hash_one(0) as u16
}

/// The name an address gives itself.
pub fn reverse(address: IpAddr) -> Option<String> {
    let answer = ask(&reverse_name(address), RecordType::Ptr);
    answer.records().iter().find_map(|r| match &r.value {
        Value::Host(h) if r.kind == RecordType::Ptr && !h.is_empty() => Some(h.clone()),
        _ => None,
    })
}

/// RFC 1035 section 3.5, RFC 3596 section 2.5.
fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(a) => {
            let nibbles = a.octets().into_iter().rev();
            let nibbles = nibbles.map(|b| format!("{:x}.{:x}.", b & 15, b >> 4));
            nibbles.collect::<String>() + "ip6.arpa"
        }
    }
}

/// What one of a zone's name servers says of it.
pub fn name_server(host: &str, zone: &str) -> NameServer {
    let time = ms(Checks::get().timeouts_ms.name_server);
    let question = Question::new(zone, RecordType::Soa);
    let ask = || {
        let to = tcp::addresses(host, PORT, Instant::now() + time).ok()?;
        datagram(&question, *to.first()?, Instant::now() + time)
    };
    // Twice: one lost datagram isn't a dead server.
    NameServer::read(ask().or_else(ask).as_ref(), zone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    /// A reply to a message, with its question and one TXT record of `text`.
    fn reply(to: &[u8], flags: [u8; 2], text: Option<&[u8]>) -> Vec<u8> {
        let mut out = to.to_vec();
        out[2..4].copy_from_slice(&flags);
        out[7] = u8::from(text.is_some());
        if let Some(text) = text {
            out.extend([0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
            out.extend((text.len() as u16 + 1).to_be_bytes());
            out.push(text.len() as u8);
            out.extend(text);
        }
        out
    }

    #[test]
    fn a_lost_and_a_forged_datagram_and_a_cut_answer() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(to).unwrap();
        thread::spawn(move || {
            let mut buffer = [0; 512];
            // The first goes unanswered.
            udp.recv_from(&mut buffer).unwrap();
            let (n, from) = udp.recv_from(&mut buffer).unwrap();
            let mut forged = reply(&buffer[..n], [0x80, 0], Some(b"forged"));
            forged[0] ^= 1;
            udp.send_to(&forged, from).unwrap();
            let cut = reply(&buffer[..n], [0x82, 0], None);
            udp.send_to(&cut, from).unwrap();
            let (mut line, _) = tcp.accept().unwrap();
            let n = line.read(&mut buffer).unwrap();
            let whole = reply(&buffer[2..n], [0x80, 0], Some(b"whole"));
            let length = (whole.len() as u16).to_be_bytes();
            line.write_all(&[&length, &whole[..]].concat()).unwrap();
        });
        let question = Question::recursive("a.test", RecordType::Txt);
        let ends = Instant::now() + Duration::from_secs(2);
        let read = resolve(&question, to.ip(), to.port(), ends);
        assert_eq!(answer(read, RecordType::Txt).texts(), ["whole"]);
    }

    #[test]
    fn an_address_backwards() {
        let v4 = reverse_name("192.0.2.10".parse().unwrap());
        assert_eq!(v4, "10.2.0.192.in-addr.arpa");
        let v6 = reverse_name("2001:db8::1".parse().unwrap());
        assert!(v6.starts_with("1.0.0.0.") && v6.ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"));
        assert_eq!(v6.len(), 64 + "ip6.arpa".len());
    }

    #[test]
    fn silence_is_not_absence() {
        let none = |code| {
            let question = Question::new("a.test", RecordType::Txt);
            let message = question.message(7).unwrap();
            Reply::read(&reply(&message, [0x80, code], None), 7)
        };
        assert_eq!(answer(none(0), RecordType::Txt), Answer::None);
        assert_eq!(answer(none(3), RecordType::Txt), Answer::None);
        assert_eq!(answer(none(2), RecordType::Txt), Answer::Failed);
        assert_eq!(answer(None, RecordType::Txt), Answer::Failed);
    }
}
