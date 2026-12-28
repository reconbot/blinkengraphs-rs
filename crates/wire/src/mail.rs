use crate::{
    ms,
    tcp::{self, Line},
    tls::{self, Secured, Trust},
};
use lookups::{
    Checks,
    mail::{ServerReading, SmtpReply},
    sending::{Reading, Security, Server},
};
use std::{
    io::{self, ErrorKind, Read, Write},
    time::Instant,
};

/// No server's greeting comes near it.
const LONGEST: usize = 16_384;

fn ends() -> Instant {
    Instant::now() + ms(Checks::get().timeouts_ms.mail)
}

fn send(line: &mut impl Write, text: &str) -> io::Result<()> {
    line.write_all(format!("{text}\r\n").as_bytes())?;
    line.flush()
}

/// Whatever came after a reply is dropped, so nothing sent before TLS began is taken for what
/// comes after it (RFC 3207 section 4.2).
fn reply(line: &mut impl Read) -> io::Result<SmtpReply> {
    let (mut unread, mut buffer) = (vec![], [0; 4096]);
    while unread.len() < LONGEST {
        let n = line.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        unread.extend(&buffer[..n]);
        if let Some(reply) = SmtpReply::read(&String::from_utf8_lossy(&unread)) {
            return Ok(reply);
        }
    }
    Err(ErrorKind::InvalidData.into())
}

/// An address literal, which tells the server nothing.
fn hello(line: &mut (impl Read + Write)) -> io::Result<SmtpReply> {
    send(line, "EHLO [127.0.0.1]")?;
    reply(line)
}

/// Whether a server takes mail from other servers, on port 25.
pub fn receiving(host: &str) -> ServerReading {
    receiving_at(host, 25)
}

fn receiving_at(host: &str, port: u16) -> ServerReading {
    let mut line = match tcp::connect(host, port, ends()) {
        Ok(line) => line,
        Err(tcp::Fault::Refused) => return ServerReading::Refused,
        Err(tcp::Fault::NoAddress) => return ServerReading::NoAddress,
        Err(_) => return ServerReading::Silent,
    };
    match reply(&mut line) {
        Ok(greeting) if greeting.code == 220 => {}
        Ok(_) => return ServerReading::TurnedAway,
        Err(_) => return ServerReading::Silent,
    }
    let Ok(answer) = hello(&mut line) else {
        return ServerReading::Silent;
    };
    let _ = send(&mut line, "QUIT");
    ServerReading::Greeted {
        encrypts: answer.offers_starttls(),
    }
}

/// Whether this network lets port 25 out at all, asked when none of a domain's servers answered.
pub fn port_25_open() -> bool {
    let up = receiving(&Checks::get().port_25_control);
    matches!(
        up,
        ServerReading::Greeted { .. } | ServerReading::TurnedAway
    )
}

/// Connects as a mail program would, up to the point where it would send a password.
pub fn sending(server: &Server) -> Reading {
    let again = || server.clone();
    let reading = match server.security {
        Security::Tls => (tcp::connect(&server.host, server.port, ends()).ok())
            .map(|line| secured(server, line, true)),
        Security::StartTls => start_tls(server),
    };
    reading.unwrap_or_else(|| Reading::Silent { server: again() })
}

/// `None` when it stopped answering.
fn start_tls(server: &Server) -> Option<Reading> {
    let mut line = tcp::connect(&server.host, server.port, ends()).ok()?;
    let none = || {
        Some(Reading::NoTls {
            server: server.clone(),
        })
    };
    if reply(&mut line).ok()?.code != 220 {
        return None;
    }
    if !hello(&mut line).ok()?.offers_starttls() {
        return none();
    }
    send(&mut line, "STARTTLS").ok()?;
    if reply(&mut line).ok()?.code != 220 {
        return none();
    }
    Some(secured(server, line, false))
}

/// `greets`: it says hello first, as it does where TLS came before anything else.
fn secured(server: &Server, line: Line, greets: bool) -> Reading {
    let server = server.clone();
    let mut line: Secured = match tls::secure(line, &server.host, Trust::Checked) {
        Ok(line) => line,
        Err(tls::Fault::BadCertificate) => return Reading::BadCertificate { server },
        Err(_) => return Reading::Silent { server },
    };
    let answered = if greets {
        reply(&mut line).is_ok_and(|r| r.code == 220)
    } else {
        hello(&mut line).is_ok_and(|r| r.code == 250)
    };
    let _ = send(&mut line, "QUIT");
    if answered {
        Reading::Secure { server }
    } else {
        Reading::Silent { server }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookups::sending::Source;
    use std::{net::TcpListener, thread};

    /// A server that says each line in turn, waiting for one between them, and hangs up.
    fn server(says: &'static [&str]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut line, _) = listener.accept().unwrap();
            for (i, text) in says.iter().enumerate() {
                if i > 0 {
                    let _ = line.read(&mut [0; 512]);
                }
                line.write_all(text.as_bytes()).unwrap();
            }
        });
        port
    }

    #[test]
    fn what_a_mail_server_does_on_port_25() {
        let up = server(&["220 a\r\n", "250-a\r\n250 STARTTLS\r\n"]);
        let at = |port| receiving_at("127.0.0.1", port);
        assert_eq!(at(up), ServerReading::Greeted { encrypts: true });
        let plain = server(&["220-a\r\n220 b\r\n", "250 a\r\n"]);
        assert_eq!(at(plain), ServerReading::Greeted { encrypts: false });
        assert_eq!(at(server(&["554 no\r\n"])), ServerReading::TurnedAway);
        assert_eq!(at(server(&["HTTP/1.1 400\r\n"])), ServerReading::Silent);
        // Freed by the end of this line, so nothing listens there.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
        assert_eq!(at(closed.unwrap().port()), ServerReading::Refused);
    }

    #[test]
    fn a_sending_server_that_does_not_encrypt() {
        let port = server(&["220 a\r\n", "250 a\r\n"]);
        let server = Server {
            host: "127.0.0.1".into(),
            port,
            security: Security::StartTls,
            source: Source::Guess,
        };
        assert_eq!(sending(&server), Reading::NoTls { server });
    }

    #[test]
    fn a_sending_server_whose_certificate_nobody_trusts() {
        let server = Server {
            host: "127.0.0.1".into(),
            port: tls::test::server("127.0.0.1", true, b"220 a\r\n"),
            security: Security::Tls,
            source: Source::Guess,
        };
        assert_eq!(sending(&server), Reading::BadCertificate { server });
    }
}
