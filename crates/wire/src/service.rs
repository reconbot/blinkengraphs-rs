use crate::{
    ms, tcp,
    tls::{self, Trust},
};
use lookups::{
    Checks,
    service::{Hello, Port, Service, wants_tls},
    sweep::{PortReading, Sweep},
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Instant,
};

/// Tries every port, a few at a time. `tried` hears how many are done.
pub fn sweep(host: &str, ports: &[Port], tried: impl Fn(usize) + Sync) -> Sweep {
    let (next, readings) = (AtomicUsize::new(0), Mutex::new(BTreeMap::new()));
    thread::scope(|s| {
        for _ in 0..Checks::get().limits.ports_at_once {
            s.spawn(|| {
                while let Some(port) = ports.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let reading = read(port, host);
                    let mut all = readings.lock().unwrap();
                    all.insert(port.port, reading);
                    tried(all.len());
                }
            });
        }
    });
    Sweep {
        readings: readings.into_inner().unwrap(),
        total: ports.len(),
    }
}

/// Connects, sends the protocol's own opening if it has one, and reads the first thing that comes
/// back. Always first without TLS, so a port that is open but fails at TLS isn't taken for a
/// closed one.
pub fn read(port: &Port, host: &str) -> PortReading {
    let silent = port.tls || port.hello == Hello::Nothing;
    let reply = match exchange(host, port, false, !silent) {
        Ok(reply) => reply,
        Err(tcp::Fault::Refused) => return PortReading::Closed,
        Err(tcp::Fault::NoAddress) => return PortReading::NoAddress,
        Err(tcp::Fault::Denied) => return PortReading::Denied,
        Err(tcp::Fault::Silent) => return PortReading::Silent,
    };
    let secured = || exchange(host, &port.over_tls(), true, true).unwrap_or_default();
    if port.tls {
        return PortReading::Open(Service::read(port, &secured()));
    }
    if port.hello == Hello::Web && (reply.is_empty() || wants_tls(&reply)) {
        let better = secured();
        if !better.is_empty() {
            return PortReading::Open(Service::read(&port.over_tls(), &better));
        }
    }
    PortReading::Open(Service::read(port, &reply))
}

/// What it sent, which may be nothing. `listens`: whether to wait for that.
fn exchange(host: &str, port: &Port, tls: bool, listens: bool) -> Result<Vec<u8>, tcp::Fault> {
    let times = &Checks::get().timeouts_ms;
    let mut line = tcp::connect(host, port.port, Instant::now() + ms(times.port_connect))?;
    if !listens {
        return Ok(vec![]);
    }
    let last = Instant::now() + ms(times.port_total);
    line.ends = Instant::now() + ms(times.port_first_byte);
    let opening = port.opening(host);
    let opening = opening.as_deref().unwrap_or_default();
    Ok(if tls {
        // Nothing private is sent, and routers and storage boxes sign their own certificates.
        match tls::secure(line, host, Trust::Any) {
            Ok(line) => hear(line, opening, last, |line, ends| line.sock.ends = ends),
            Err(_) => vec![],
        }
    } else {
        hear(line, opening, last, |line, ends| line.ends = ends)
    })
}

fn hear<S: Read + Write>(
    mut line: S,
    opening: &[u8],
    last: Instant,
    wait: impl Fn(&mut S, Instant),
) -> Vec<u8> {
    let times = &Checks::get().timeouts_ms;
    let (mut heard, mut buffer) = (vec![], [0; 16_384]);
    let sent = line.write_all(opening).and_then(|()| line.flush());
    wait(
        &mut line,
        last.min(Instant::now() + ms(times.port_first_byte)),
    );
    while sent.is_ok() && heard.len() < Checks::get().limits.service_bytes {
        match line.read(&mut buffer) {
            Ok(n) if n > 0 => heard.extend(&buffer[..n]),
            _ => break,
        }
        // One byte at a time would otherwise never be quiet.
        wait(&mut line, last.min(Instant::now() + ms(times.port_quiet)));
    }
    heard
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn port(port: u16, hello: Hello) -> Port {
        Port {
            port,
            usual: String::new(),
            hello,
            tls: false,
        }
    }

    #[test]
    fn a_port_that_speaks_and_one_that_is_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut line, _) = listener.accept().unwrap();
            line.write_all(b"SSH-2.0-Open").unwrap();
            thread::sleep(ms(100));
            line.write_all(b"SSH_9.9\r\n").unwrap();
            // Holds the line open, as a server does.
            let _ = line.read(&mut [0; 64]);
        });
        // Freed by the end of this line, so nothing listens there.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
        let closed = closed.unwrap().port();
        let ports = [port(open, Hello::Listen), port(closed, Hello::Web)];
        let sweep = sweep("127.0.0.1", &ports, |_| {});
        assert_eq!(sweep.readings[&closed], PortReading::Closed);
        let PortReading::Open(service) = &sweep.readings[&open] else {
            panic!("{:?}", sweep.readings[&open]);
        };
        assert!(service.name.contains("OpenSSH"), "{service:?}");
    }

    #[test]
    fn a_port_that_wants_tls_and_signs_its_own_certificate() {
        let says = b"HTTP/1.1 200 OK\r\nServer: nginx/1.2\r\n\r\n";
        let mut secure = port(tls::test::server("a.test", false, says), Hello::Web);
        secure.tls = true;
        let PortReading::Open(service) = read(&secure, "127.0.0.1") else {
            panic!("closed");
        };
        assert!(service.identified, "{service:?}");
    }
}
