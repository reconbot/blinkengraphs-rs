//! Gets a file or a page from a stranger's web server.

use crate::{
    ms, tcp,
    tls::{self, Trust},
};
use lookups::{
    Checks, built_with,
    names::{self, CertificateNames},
    policy::Failure,
    web::WebReply,
};
use std::{
    collections::HashMap,
    io::{Read, Write},
    ops::Range,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Url {
    tls: bool,
    /// Without brackets, for an IPv6 literal.
    host: String,
    port: Option<u16>,
    /// The path and the query.
    path: String,
}

impl Url {
    fn parse(text: &str) -> Option<Url> {
        let (scheme, rest) = text.split_once("://")?;
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let rest = rest.split('#').next()?;
        let (at, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let at = at.rsplit('@').next()?;
        let (host, port) = match at.strip_prefix('[') {
            Some(v6) => {
                let (host, port) = v6.split_once(']')?;
                (host, port.strip_prefix(':'))
            }
            None => at.split_once(':').map_or((at, None), |(h, p)| (h, Some(p))),
        };
        // These go into the request, where a line break would start another header.
        let printable = |s: &str| s.bytes().all(|b| (33..127).contains(&b));
        if host.is_empty() || !printable(host) {
            return None;
        }
        Some(Url {
            tls,
            host: host.into(),
            port: match port {
                None | Some("") => None,
                Some(p) => Some(p.parse().ok().filter(|p| *p > 0)?),
            },
            path: escaped(&if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{path}")
            }),
        })
    }

    /// Where a `Location` header leads from here (RFC 3986 section 5.2).
    fn join(&self, to: &str) -> Option<Url> {
        let to = to.trim();
        let scheme = if self.tls { "https" } else { "http" };
        if let Some(rest) = to.strip_prefix("//") {
            return Url::parse(&format!("{scheme}://{rest}"));
        }
        let end = to.find([':', '/', '?', '#']);
        if end.is_some_and(|i| to[i..].starts_with(':')) {
            return Url::parse(to);
        }
        let to = to.split('#').next()?;
        let whole = self.path.split('?').next()?;
        let path = match to.chars().next() {
            None => self.path.clone(),
            Some('/') => to.to_string(),
            Some('?') => format!("{whole}{to}"),
            Some(_) => format!("{}{to}", &whole[..=whole.rfind('/')?]),
        };
        Some(Url {
            path: escaped(&path),
            ..self.clone()
        })
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        host + &self.port.map_or(String::new(), |p| format!(":{p}"))
    }
}

fn escaped(path: &str) -> String {
    let one = |b: u8| match b {
        33..127 => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    };
    path.bytes().map(one).collect()
}

/// How to ask.
#[derive(Clone, Debug)]
pub struct Get {
    /// For the headers alone.
    pub head: bool,
    /// Of the body, in bytes.
    pub limit: usize,
    /// How many to follow.
    pub redirects: usize,
    /// Whether `http` will do.
    pub plain: bool,
    /// Only these bytes of it; a server that gives anything else has failed.
    pub range: Option<Range<u64>>,
    /// For all of it, redirects included.
    pub within: Duration,
}

impl Default for Get {
    fn default() -> Self {
        Get {
            head: false,
            limit: Checks::get().limits.file_bytes,
            redirects: 0,
            plain: false,
            range: None,
            within: ms(Checks::get().timeouts_ms.web),
        }
    }
}

impl Get {
    /// The reply, and the host it came from in the end.
    pub fn get(&self, url: &str) -> Result<(WebReply, String), Failure> {
        let ends = Instant::now() + self.within;
        let mut url = Url::parse(url).ok_or(Failure::Unreachable)?;
        for left in (0..=self.redirects).rev() {
            let reply = self.once(&url, ends)?;
            let moved = matches!(reply.status, 301 | 302 | 303 | 307 | 308) && left > 0;
            match reply.headers.get("location") {
                Some(to) if moved => url = url.join(to).ok_or(Failure::Unreachable)?,
                _ => return Ok((reply, url.host)),
            }
        }
        Err(Failure::Unreachable)
    }

    /// A file's whole content.
    pub fn file(&self, url: &str) -> Result<Vec<u8>, Failure> {
        let (reply, _) = self.get(url)?;
        match reply {
            r if r.status != self.good() => Err(Failure::Status(r.status)),
            r if r.is_cut => Err(Failure::Invalid),
            r => Ok(r.body),
        }
    }

    fn good(&self) -> u16 {
        if self.range.is_some() { 206 } else { 200 }
    }

    fn once(&self, url: &Url, ends: Instant) -> Result<WebReply, Failure> {
        if !url.tls && !self.plain {
            return Err(Failure::Unreachable);
        }
        // A server that is there says something sooner.
        let first = ends.min(Instant::now() + Duration::from_secs(8));
        let port = url.port.unwrap_or(if url.tls { 443 } else { 80 });
        let line = tcp::connect(&url.host, port, first).map_err(|_| Failure::Unreachable)?;
        let range = self.range.as_ref().map_or(String::new(), |r| {
            format!("Range: bytes={}-{}\r\n", r.start, r.end.saturating_sub(1))
        });
        let request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: blinkengraphs\r\nAccept: */*\r\n\
             Accept-Language: en\r\nAccept-Encoding: identity\r\n{range}Connection: close\r\n\r\n",
            if self.head { "HEAD" } else { "GET" },
            url.path,
            url.authority()
        );
        if !url.tls {
            return self.exchange(line, &request, |line| line.ends = ends);
        }
        let line = tls::secure(line, &url.host, Trust::Checked).map_err(|e| match e {
            tls::Fault::BadCertificate => Failure::BadCertificate,
            _ => Failure::Unreachable,
        })?;
        self.exchange(line, &request, |line| line.sock.ends = ends)
    }

    /// The body of anything but what was asked for is left unread.
    fn exchange<S: Read + Write>(
        &self,
        mut line: S,
        request: &str,
        heard: impl Fn(&mut S),
    ) -> Result<WebReply, Failure> {
        let mut reply = WebReply::new(self.limit, self.head);
        let sent = line.write_all(request.as_bytes());
        sent.and_then(|()| line.flush())
            .map_err(|_| Failure::Unreachable)?;
        let mut buffer = vec![0; 65_536];
        loop {
            let taken = match line.read(&mut buffer) {
                Ok(0) | Err(_) => {
                    // Many close without TLS's goodbye; what arrived still counts, if it is whole.
                    reply.close().map_err(|_| Failure::Unreachable)?;
                    return Ok(reply);
                }
                Ok(n) => &buffer[..n],
            };
            reply.append(taken).map_err(|_| Failure::Unreachable)?;
            if reply.is_complete || reply.has_headers && reply.status != self.good() {
                return Ok(reply);
            }
            if reply.has_headers {
                heard(&mut line);
            }
        }
    }
}

/// What a web server says of itself; empty when it doesn't answer. A redirect isn't followed,
/// since it may lead to another company's server.
pub fn headers(host: &str, port: u16) -> HashMap<String, String> {
    let get = Get {
        head: true,
        within: ms(Checks::get().timeouts_ms.web_headers),
        ..Get::default()
    };
    get.get(&front(host, port))
        .map_or_else(|_| HashMap::new(), |(reply, _)| reply.headers)
}

fn front(host: &str, port: u16) -> String {
    let url = Url {
        tls: true,
        host: host.into(),
        port: (port != 443).then_some(port),
        path: "/".into(),
    };
    format!("https://{}/", url.authority())
}

/// What came of reading a site's front page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrontPage {
    /// What it was made with, and the host it came from in the end.
    Read(Vec<built_with::Tool>, String),
    /// The site didn't give it: some turn away anything but a browser.
    Refused(u16),
    NotHtml,
    Unanswered,
}

/// What the front page says it was made with. Redirects are followed, as a browser does; its
/// scripts don't run, and nothing it refers to is loaded.
pub fn front_page(host: &str, port: u16) -> FrontPage {
    let get = Get {
        redirects: 10,
        ..Get::default()
    };
    let Ok((reply, host)) = get.get(&front(host, port)) else {
        return FrontPage::Unanswered;
    };
    let says = |name: &str, part: &str| {
        let value = reply.headers.get(name);
        value.is_some_and(|v| v.to_lowercase().contains(part))
    };
    if reply.status != 200 {
        return FrontPage::Refused(reply.status);
    }
    if !says("content-type", "html") {
        return FrontPage::NotHtml;
    }
    // Asked not to, some servers compress it all the same.
    let html = if says("content-encoding", "gzip") {
        match unzip(&reply.body) {
            Some(html) => html,
            None => return FrontPage::NotHtml,
        }
    } else {
        reply.body
    };
    let headers = reply.headers.into_iter().collect();
    let tools = built_with::read(&html, &headers, &reply.cookies, &host);
    FrontPage::Read(tools, host)
}

/// A domain's MTA-STS policy file. Senders follow no redirect (RFC 8461 section 3.3).
pub fn policy(url: &str) -> Result<String, Failure> {
    let get = Get {
        limit: Checks::get().limits.policy_bytes,
        ..Get::default()
    };
    let file = get.file(url)?;
    Ok(String::from_utf8_lossy(&file).into_owned())
}

/// The hostnames under a domain that public certificates name. `None` when the index didn't answer.
pub fn certificate_names(domain: &str) -> Option<CertificateNames> {
    let index = &Checks::get().certificate_names;
    names::search(domain, index.blocks, &|path, range| {
        let limit = range.as_ref().map_or(65_536, |r| r.end - r.start);
        let get = Get {
            // One more, since a body that reaches its limit counts as cut.
            limit: usize::try_from(limit).ok()? + 1,
            range,
            ..Get::default()
        };
        get.file(&format!("{}{path}", index.url)).ok()
    })
}

/// Up to the most a file may be, so a small one can't fill the memory.
pub(crate) fn unzip(data: &[u8]) -> Option<Vec<u8>> {
    let limit = Checks::get().limits.file_bytes as u64;
    let mut out = vec![];
    let unzipped = flate2::read::GzDecoder::new(data);
    unzipped.take(limit + 1).read_to_end(&mut out).ok()?;
    (!out.is_empty() && out.len() as u64 <= limit).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_where_a_redirect_leads() {
        let u = |s| Url::parse(s).unwrap();
        let shown = |u: Url| {
            let scheme = if u.tls { "https" } else { "http" };
            format!("{scheme}://{}{}", u.authority(), u.path)
        };
        assert_eq!(shown(u("HTTPS://a.test")), "https://a.test/");
        assert_eq!(
            shown(u("http://me@[2001:db8::1]:81?q=1#x")),
            "http://[2001:db8::1]:81/?q=1"
        );
        for bad in [
            "a.test",
            "ftp://a.test",
            "https://",
            "https://a\r\nb/",
            "https://a:0/",
        ] {
            assert_eq!(Url::parse(bad), None, "{bad}");
        }
        let from = u("https://a.test/one/two?q");
        for (to, leads) in [
            ("/x", "https://a.test/x"),
            ("x y", "https://a.test/one/x%20y"),
            ("?r", "https://a.test/one/two?r"),
            ("//b.test/x", "https://b.test/x"),
            ("http://b.test", "http://b.test/"),
            ("x?u=http://c.test", "https://a.test/one/x?u=http://c.test"),
        ] {
            assert_eq!(shown(from.join(to).unwrap()), leads, "{to}");
        }
        assert_eq!(from.join("mailto:a@b.test"), None);
    }

    /// Answers each connection with the next of `says`.
    fn server(says: Vec<&'static str>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for text in says {
                let (mut line, _) = listener.accept().unwrap();
                let _ = line.read(&mut [0; 4096]);
                let _ = line.write_all(text.as_bytes());
            }
        });
        format!("http://{at}/")
    }

    #[test]
    fn what_a_file_comes_to() {
        let get = Get {
            plain: true,
            redirects: 1,
            limit: 8,
            within: Duration::from_secs(3),
            head: false,
            range: None,
        };
        let file = |says| {
            get.file(&server(says))
                .map(|b| String::from_utf8(b).unwrap())
        };
        let moved = "HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n";
        let whole = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let short = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nok";
        let long = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789";
        assert_eq!(file(vec![moved, whole]).unwrap(), "ok");
        assert!(matches!(
            file(vec![moved, moved]),
            Err(Failure::Status(302))
        ));
        assert!(matches!(file(vec![short]), Err(Failure::Unreachable)));
        assert!(matches!(file(vec![long]), Err(Failure::Invalid)));
        let missing = "HTTP/1.1 404 No\r\n\r\n";
        assert!(matches!(file(vec![missing]), Err(Failure::Status(404))));
        // Plain HTTP is asked for by name.
        let strict = Get {
            plain: false,
            ..get.clone()
        };
        assert!(strict.file(&server(vec![])).is_err());
        // The whole file, where a part was asked for, could be gigabytes.
        let part = Get {
            range: Some(2..4),
            ..get
        };
        let partial = "HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(part.file(&server(vec![partial])).unwrap(), b"ok");
        let all = part.file(&server(vec![whole]));
        assert!(matches!(all, Err(Failure::Status(200))));
    }
}
