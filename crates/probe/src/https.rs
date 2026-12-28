//! HTTP and HTTPS requests on Linux and macOS: rustls, with the system's certificates.

use crate::{
    http::Url,
    net::Deadline,
    transport::{HttpAnswer, HttpTiming, Sent},
};
use rustls::{ClientConfig, ClientConnection, pki_types::ServerName};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

/// TLS with the system's own certificates: the distribution's on Linux, the keychain's on macOS.
fn tls() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            // With no store every handshake fails, which `probe` reports as a TLS failure.
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            Arc::new(client(roots))
        })
        .clone()
}

fn client(roots: rustls::RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("the provider supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// One `HEAD` on a fresh connection, straight to the server: unlike WinHTTP on Windows, it
/// follows no proxy setting.
pub fn http(url: &Url, timeout: Duration) -> Sent<HttpAnswer> {
    match request("HEAD", url, timeout, tls()) {
        Ok((answer, _)) => Sent::Reply(answer),
        Err(e) => e,
    }
}

/// The body of a `GET` of an `https://` URL; `None` unless the server answers 200.
pub fn https_get(url: &str, timeout: Duration) -> Option<String> {
    let (answer, response) = request("GET", &Url::parse(url)?, timeout, tls()).ok()?;
    let body = response.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    (answer.status == 200)
        .then(|| String::from_utf8(response[body..].to_vec()).ok())
        .flatten()
}

// The error is the outcome itself, once per request; boxing it would only cost a line at each `?`.
#[allow(clippy::result_large_err)]
fn request(
    verb: &str,
    url: &Url,
    timeout: Duration,
    tls: Arc<ClientConfig>,
) -> Result<(HttpAnswer, Vec<u8>), Sent<HttpAnswer>> {
    let lost = |_| Sent::Lost;
    let start = Instant::now();
    let deadline = start + timeout;
    let to = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(lost)?
        .next()
        .ok_or(Sent::Lost)?;
    let resolved = Instant::now();
    let left = deadline.saturating_duration_since(resolved);
    if left.is_zero() {
        return Err(Sent::Lost);
    }
    let tcp = TcpStream::connect_timeout(&to, left).map_err(|e| crate::net::refused(&e))?;
    let _ = tcp.set_nodelay(true);
    let mut stream = Deadline { tcp, deadline };
    let connected = Instant::now();
    let text = format!(
        "{verb} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: blinkengraphs/{}\r\nConnection: close\r\n\r\n",
        url.path,
        url.server_name(),
        model::VERSION,
    );
    let mut shaken = None;
    let (sent, first, response) = if url.tls {
        let name = ServerName::try_from(url.host.clone()).map_err(|_| Sent::Failed)?;
        let mut session = ClientConnection::new(tls, name).map_err(|_| Sent::Failed)?;
        while session.is_handshaking() {
            session.complete_io(&mut stream).map_err(|e| {
                // rustls reports its own errors, a bad certificate among them, as InvalidData.
                if e.kind() == ErrorKind::InvalidData {
                    Sent::Failed
                } else {
                    Sent::Lost
                }
            })?;
        }
        shaken = Some(Instant::now());
        exchange(&mut rustls::Stream::new(&mut session, &mut stream), &text)
    } else {
        exchange(&mut stream, &text)
    }
    .map_err(lost)?;
    let line = String::from_utf8_lossy(&response);
    let mut words = line.split_whitespace();
    // `1.1`; the log and the terminal repeat it, so nothing longer or stranger counts.
    let version = words
        .next()
        .and_then(|v| v.strip_prefix("HTTP/"))
        .filter(|v| v.len() <= 3 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    let status = words.next().and_then(|s| s.parse().ok());
    let (Some(version), Some(status)) = (version, status) else {
        return Err(Sent::Lost);
    };
    Ok((
        HttpAnswer {
            rtt: first - start,
            status,
            version: Some(version.into()),
            timing: Some(HttpTiming {
                dns: url
                    .host
                    .parse::<IpAddr>()
                    .is_err()
                    .then(|| resolved - start),
                connect: Some(connected - resolved),
                tls: shaken.map(|t| t - connected),
                request_sent: Some(sent - shaken.unwrap_or(connected)),
                first_byte: Some(first - sent),
            }),
        },
        response,
    ))
}

/// Sends `text` and reads what comes back, up to 16 KiB: when it was sent, when the first of
/// the answer came, and the answer.
fn exchange(s: &mut (impl Read + Write), text: &str) -> io::Result<(Instant, Instant, Vec<u8>)> {
    s.write_all(text.as_bytes())?;
    s.flush()?;
    let sent = Instant::now();
    let mut out = Vec::new();
    let mut first = None;
    let mut buf = [0u8; 4096];
    while out.len() < 16 * 1024 {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                first.get_or_insert_with(Instant::now);
                out.extend_from_slice(&buf[..n]);
            }
            // Many servers close without TLS's goodbye; what arrived still counts.
            Err(_) if first.is_some() => break,
            Err(e) => return Err(e),
        }
        if text.starts_with("HEAD") && out.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let first = first.ok_or(ErrorKind::UnexpectedEof)?;
    Ok((sent, first, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const T: Duration = Duration::from_secs(2);

    fn serve(reply: &'static [u8]) -> Url {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let _ = c.read(&mut [0u8; 1024]);
            c.write_all(reply).unwrap();
        });
        Url::parse(&format!("http://{addr}/")).unwrap()
    }

    #[test]
    fn a_request_reads_the_status_line_and_times_each_phase() {
        let url = serve(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        let a = http(&url, T).reply().unwrap();
        assert_eq!((a.status, a.version.as_deref()), (404, Some("1.1")));
        let t = a.timing.unwrap();
        assert!(t.dns.is_none() && t.tls.is_none());
        assert!(t.connect.unwrap() + t.first_byte.unwrap() <= a.rtt);
    }

    #[test]
    fn a_status_line_that_is_not_http_is_no_answer() {
        for reply in [
            &b"HTTP/\x1b[2J 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 99999 OK\r\n\r\n",
            b"\xff\xfe\r\n\r\n",
        ] {
            assert_eq!(http(&serve(reply), T), Sent::Lost);
        }
    }

    #[test]
    fn a_tls_failure_is_not_a_loss() {
        let mut url = serve(b"this is not TLS");
        url.tls = true;
        assert_eq!(http(&url, T), Sent::Failed);
    }

    #[test]
    fn silence_ends_at_the_timeout() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", l.local_addr().unwrap())).unwrap();
        let start = Instant::now();
        assert_eq!(http(&url, Duration::from_millis(200)), Sent::Lost);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
