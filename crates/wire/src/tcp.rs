use std::{
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// Why there is no connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The name has no address.
    NoAddress,
    /// The host answered that nothing listens there.
    Refused,
    /// This computer's firewall let nothing out.
    Denied,
    Silent,
}

/// The lead one address gets over the next (RFC 8305 section 5).
const STAGGER: Duration = Duration::from_millis(250);
/// A stranger's name can have hundreds.
const MOST_ADDRESSES: usize = 8;

/// The addresses of a host, by the system's resolver. It can't be told how long to take, so it
/// runs on a thread that may outlive this.
pub fn addresses(host: &str, port: u16, ends: Instant) -> Result<Vec<SocketAddr>, Fault> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![(ip, port).into()]);
    }
    let (sender, found) = mpsc::channel();
    let host = host.to_string();
    thread::spawn(move || {
        let all = (host.as_str(), port).to_socket_addrs();
        sender.send(all.map(|a| a.take(MOST_ADDRESSES).collect::<Vec<_>>()))
    });
    match found.recv_timeout(left(ends)) {
        Ok(Ok(all)) if !all.is_empty() => Ok(all),
        Ok(_) => Err(Fault::NoAddress),
        Err(_) => Err(Fault::Silent),
    }
}

/// Connects to whichever of a host's addresses answers first.
pub fn connect(host: &str, port: u16, ends: Instant) -> Result<Line, Fault> {
    let all = addresses(host, port, ends)?;
    let (sender, tried) = mpsc::channel();
    for (i, address) in all.iter().copied().enumerate() {
        let sender = sender.clone();
        thread::spawn(move || {
            thread::sleep(STAGGER * i as u32);
            let time = left(ends).max(Duration::from_millis(1));
            // Nobody hears it once another has won.
            let _ = sender.send(TcpStream::connect_timeout(&address, time));
        });
    }
    drop(sender);
    let mut worst = Fault::Silent;
    while let Ok(tried) = tried.recv_timeout(left(ends)) {
        match tried {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(Line { tcp, ends });
            }
            Err(e) => match e.kind() {
                ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => worst = Fault::Refused,
                ErrorKind::PermissionDenied if worst == Fault::Silent => worst = Fault::Denied,
                _ => {}
            },
        }
    }
    Err(worst)
}

pub fn left(ends: Instant) -> Duration {
    ends.saturating_duration_since(Instant::now())
}

/// A connection whose every read and write ends by `ends`, however slowly the other side goes.
pub struct Line {
    tcp: TcpStream,
    pub ends: Instant,
}

impl Line {
    fn left(&self) -> io::Result<Duration> {
        let left = left(self.ends);
        if left.is_zero() {
            Err(ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
    }
}

impl Read for Line {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.left()?))?;
        self.tcp.read(buf)
    }
}

impl Write for Line {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.left()?))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}
