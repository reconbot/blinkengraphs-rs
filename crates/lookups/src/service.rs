//! What answers on an open port, as far as it says (spec `rules/services.md`).

use crate::{
    Reply, Value,
    recog::{Family, Match},
    tidy,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::LazyLock};

/// What is done once connected.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "hello", rename_all = "lowercase")]
pub enum Hello {
    /// Wait: the server speaks first.
    Listen,
    /// Ask for the front page.
    Web,
    /// Send the protocol's own opening. None signs in with a name or changes anything.
    Send { opening: Opening },
    /// Send nothing. A printer prints what it is sent.
    Nothing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Opening {
    DnsVersion,
    Ldap,
    Smb,
    Rtsp,
    SqlServer,
    Mqtt,
    RemoteDesktop,
    Postgres,
    Redis,
}

/// A port worth trying on any host, and how to get what listens there to say what it is.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Port {
    pub port: u16,
    /// What this port is for, by registration or by habit.
    pub usual: String,
    #[serde(flatten)]
    pub hello: Hello,
    #[serde(default)]
    pub tls: bool,
}

#[derive(Deserialize)]
struct Table {
    ports: Vec<Port>,
    openings: HashMap<Opening, Bytes>,
}

#[derive(Deserialize)]
struct Bytes {
    hex: String,
}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/lookups/ports.json"
    )))
    .expect("spec/lookups/ports.json")
});

impl Port {
    /// The common ports, and the one the person typed. That one is asked for a web page: a server
    /// that speaks first says what it is anyway.
    pub fn list(typed: Option<u16>) -> Vec<Port> {
        let mut ports = TABLE.ports.clone();
        if let Some(port) = typed.filter(|t| !ports.iter().any(|p| p.port == *t)) {
            ports.push(Port {
                port,
                usual: String::new(),
                hello: Hello::Web,
                tls: false,
            });
            ports.sort_by_key(|p| p.port);
        }
        ports
    }

    /// The same port, spoken to over TLS.
    pub fn over_tls(&self) -> Port {
        Port {
            tls: true,
            ..self.clone()
        }
    }

    /// What to send to `host`; `None` to send nothing.
    pub fn opening(&self, host: &str) -> Option<Vec<u8>> {
        match &self.hello {
            Hello::Listen | Hello::Nothing => None,
            Hello::Send { opening } => {
                let hex = &TABLE.openings[opening].hex;
                let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex");
                Some((0..hex.len()).step_by(2).map(byte).collect())
            }
            Hello::Web => {
                let mut at = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.to_string()
                };
                if self.port != if self.tls { 443 } else { 80 } {
                    at += &format!(":{}", self.port);
                }
                let request = format!(
                    "GET / HTTP/1.1\r\nHost: {at}\r\nUser-Agent: blinkengraphs\r\nAccept: */*\r\n\
                     Connection: close\r\n\r\n"
                );
                Some(request.into_bytes())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Service {
    #[serde(skip)]
    pub port: u16,
    /// The software where it is known, else the kind of service, else "Open".
    pub name: String,
    /// The kind of service, what it runs on, and anything else it said, a line each.
    pub details: Vec<String>,
    /// Something the owner may not want.
    pub warning: Option<String>,
    /// It said enough to tell what kind of service it is.
    pub identified: bool,
}

impl Service {
    /// What it is, from the first thing it sent. The bytes decide, not the port: SSH on 443 is
    /// SSH.
    pub fn read(port: &Port, reply: &[u8]) -> Service {
        if let Some(found) = Finding::read(reply, port) {
            let over = if port.tls { ", over TLS" } else { "" };
            let mut details = match &found.name {
                Some(_) => vec![format!("{}{over}", found.kind)],
                None if port.tls => vec!["Over TLS".into()],
                None => vec![],
            };
            details.extend(found.details);
            return Service {
                port: port.port,
                name: found.name.unwrap_or(found.kind.into()),
                details,
                warning: found.warning.map(str::to_string),
                identified: true,
            };
        }
        // Bytes that aren't text would read as noise.
        let is_text = reply.iter().all(|b| matches!(b, 9 | 10 | 13 | 32..));
        let line = if is_text {
            tidy(&String::from_utf8_lossy(reply))
        } else {
            String::new()
        };
        let mut details = vec![];
        if !line.is_empty() {
            details.push(format!("It says “{line}”"));
        } else if port.hello != Hello::Nothing {
            details.push("It didn't say what it is.".into());
        }
        if !port.usual.is_empty() {
            details.push(format!("This port is usually {}.", port.usual));
        }
        Service {
            port: port.port,
            name: "Open".into(),
            details,
            warning: None,
            identified: false,
        }
    }
}

/// A web server that was asked in the clear and wants TLS: a TLS alert, or a page saying so.
pub fn wants_tls(reply: &[u8]) -> bool {
    if matches!(reply, [0x15 | 0x16, 3, _, ..]) {
        return true;
    }
    let text = String::from_utf8_lossy(&reply[..reply.len().min(2048)]);
    text.starts_with("HTTP/")
        && text.contains("HTTPS")
        && Head::read(&text).is_some_and(|h| h.status == 400)
}

#[derive(Default)]
struct Finding {
    kind: &'static str,
    name: Option<String>,
    details: Vec<String>,
    warning: Option<&'static str>,
}

const OPEN_TO_ALL: &str = "It lets anyone in without a password.";
const ASKS: &str = "Asks for a password";
const TURNS_AWAY: &str = "It turns this device away";

impl Finding {
    fn of(kind: &'static str) -> Finding {
        Finding {
            kind,
            ..Default::default()
        }
    }

    fn with(self, detail: impl Into<String>) -> Finding {
        let mut details = self.details;
        details.push(detail.into());
        Finding { details, ..self }
    }

    fn warns(self, warning: &'static str) -> Finding {
        Finding {
            warning: Some(warning),
            ..self
        }
    }

    fn named(self, name: &str) -> Finding {
        Finding {
            name: Some(name.into()),
            ..self
        }
    }

    fn read(bytes: &[u8], port: &Port) -> Option<Finding> {
        if bytes.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(bytes);
        spoken(&text, port)
            .or_else(|| packet(bytes))
            .or_else(|| answer(bytes, &text, port))
    }
}

/// Protocols of text, each known by how its first line begins.
fn spoken(text: &str, port: &Port) -> Option<Finding> {
    let lines: Vec<&str> = text.split(['\n', '\r']).filter(|l| !l.is_empty()).collect();
    let first = *lines.first()?;
    if first.starts_with("SSH-") {
        let software = first.splitn(3, '-').last().unwrap_or("");
        return Some(greeting("SSH", Family::Ssh, &[software], software));
    }
    if first.starts_with("HTTP/") {
        return web(text);
    }
    if first.starts_with("RTSP/") {
        let head = Head::read(text);
        let server = head.as_ref().and_then(|h| h.field("server"));
        let kind = "Camera or video stream (RTSP)";
        let texts: Vec<&str> = server.into_iter().collect();
        return Some(greeting(
            kind,
            Family::Rtsp,
            &texts,
            server.unwrap_or_default(),
        ));
    }
    if first.starts_with("RFB ") {
        let found = Finding::of("Screen sharing (VNC)");
        // Apple's own version number, which Screen Sharing on a Mac sends.
        return Some(if first.starts_with("RFB 003.889") {
            found.named("macOS Screen Sharing")
        } else {
            found
        });
    }
    let after = |words: usize| first.splitn(words + 1, ' ').nth(words).unwrap_or("");
    if ["* OK", "* PREAUTH", "* BYE"]
        .iter()
        .any(|s| first.starts_with(s))
    {
        return Some(greeting("Mail (IMAP)", Family::Imap, &[after(2)], after(2)));
    }
    if first.starts_with("+OK") {
        return Some(greeting("Mail (POP3)", Family::Pop, &[after(1)], after(1)));
    }

    let code = first.get(..3)?;
    if !["220", "421", "554", "530"].contains(&code)
        || !matches!(first[3..].chars().next(), None | Some(' ' | '-'))
    {
        return None;
    }
    let said: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix(code))
        .map(|l| l.char_indices().nth(1).map_or("", |(i, _)| &l[i..]))
        .collect();
    // FTP and SMTP greet alike, so the words decide and then the port.
    let all = said.join(" ").to_lowercase();
    let mail = all.contains("smtp") || !all.contains("ftp") && port.usual.contains("SMTP");
    if !mail && !all.contains("ftp") && port.usual != "FTP" {
        return None;
    }
    // A greeting of several lines is matched whole, then line by line.
    let whole = said.join("\r\n");
    let mut texts = vec![];
    if said.len() > 1 {
        texts.push(whole.as_str());
    }
    texts.extend(&said);
    let (kind, family) = if mail {
        ("Mail (SMTP)", Family::Smtp)
    } else {
        ("FTP", Family::Ftp)
    };
    let found = greeting(kind, family, &texts, said[0]);
    Some(if code == "220" {
        found
    } else {
        found.with("It turns this network away")
    })
}

fn greeting(kind: &'static str, family: Family, texts: &[&str], said: &str) -> Finding {
    let found = texts.iter().find_map(|t| Match::find(family, t));
    let of = |f: fn(&Match) -> Option<String>| found.as_ref().and_then(f);
    let (software, device) = (of(Match::software), of(Match::device));
    let mut details = vec![];
    details.extend(of(Match::system).map(|s| format!("On {s}")));
    if software.is_some() {
        details.extend(device.clone());
    }
    let name = software.or(device);
    let said = tidy(said);
    // Its own words, where nothing recognized them.
    if name.is_none() && !said.is_empty() {
        details.push(format!("It says “{said}”"));
    }
    Finding {
        kind,
        name,
        details,
        warning: None,
    }
}

fn web(text: &str) -> Option<Finding> {
    let head = Head::read(text)?;
    let server = head.field("server");
    let program = server.and_then(|s| Match::find(Family::Http, s));
    let name = |m: &Match| m.software().or_else(|| m.device());
    // The page and its sign-in name the application, which the Server header seldom does.
    let app = [
        (Family::Title, head.title.as_deref()),
        (Family::Realm, head.field("www-authenticate")),
    ]
    .into_iter()
    .filter_map(|(family, text)| Match::find(family, text?))
    .find(|m| name(m).is_some());
    let running =
        (program.as_ref().and_then(name)).or_else(|| server.map(tidy).filter(|s| !s.is_empty()));
    let page = app.as_ref().and_then(name);
    // nginx's own front page names nginx, without the version its header gives.
    let is_new = |p: &String| !running.as_ref().is_some_and(|r| r.starts_with(p));
    let name = page.filter(is_new).or(running.clone());
    let mut found = Finding {
        kind: "Web server",
        name: name.clone(),
        ..Default::default()
    };
    if let Some(running) = running
        && Some(&running) != name.as_ref()
    {
        found = found.with(format!("Served by {running}"));
    }
    // "nginx/1.24.0 (Ubuntu)": the comment is where a server puts its system.
    let comment = || {
        let inside = server?.split('(').nth(1)?.split(')').next()?;
        let is_word = !inside.is_empty() && inside.chars().all(char::is_alphabetic);
        is_word.then(|| tidy(inside))
    };
    let system = (program.as_ref().and_then(Match::system))
        .or_else(|| app.as_ref().and_then(Match::system))
        .or_else(comment);
    if let Some(system) = system
        && Some(&system) != name.as_ref()
    {
        found = found.with(format!("On {system}"));
    }
    if let Some(title) = head.title.as_deref().map(|t| tidy(&plain(t)))
        && !title.is_empty()
        && Some(&title) != name.as_ref()
    {
        found = found.with(format!("Page title “{title}”"));
    }
    let site = head.field("location").and_then(site);
    Some(match (head.status, site) {
        (300..400, Some(site)) => found.with(format!("Sends visitors to {}", tidy(&site))),
        (401, _) => found.with(ASKS),
        (400.., _) => found.with(format!("Answers with error {}", head.status)),
        _ => found,
    })
}

/// The scheme and host of an address; `None` where it names no host.
fn site(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("//")?;
    if !scheme.is_empty() && !scheme.ends_with(':') || scheme.contains('/') {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = if host.starts_with('[') {
        &host[..=host.find(']')?]
    } else {
        host.split(':').next()?
    };
    let scheme = if scheme.is_empty() {
        String::new()
    } else {
        format!("{scheme}//")
    };
    (!host.is_empty()).then(|| format!("{scheme}{host}"))
}

/// The few entities titles use.
fn plain(html: &str) -> String {
    [
        ("&nbsp;", " "),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&#039;", "'"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&ndash;", "–"),
        ("&mdash;", "—"),
        ("&middot;", "·"),
        ("&amp;", "&"),
    ]
    .iter()
    .fold(html.to_string(), |t, (from, to)| t.replace(from, to))
}

/// Binary protocols whose servers speak first, or whose replies carry a mark of their own.
fn packet(b: &[u8]) -> Option<Finding> {
    if let [0xFF, 0xFB..=0xFE, _, _, ..] = b {
        return Some(telnet(b));
    }
    // A MySQL packet: 3 bytes of length, sequence 0, then the greeting (10) or an error (255).
    if let [a, c, d, 0, kind, rest @ ..] = b
        && rest.len() > 1
        && u32::from_le_bytes([*a, *c, *d, 0]) as usize == b.len() - 4
    {
        let database = "MySQL or MariaDB database";
        if *kind == 10
            && let Some(end) = rest.iter().position(|b| *b == 0)
        {
            let version = String::from_utf8_lossy(&rest[..end]);
            return Some(greeting(database, Family::Mysql, &[&version], &version));
        }
        if *kind == 0xFF {
            return Some(Finding::of(database).with(TURNS_AWAY));
        }
    }
    if b.len() >= 72 && b[4..8] == *b"\xFESMB" {
        return Some(Finding::of("Windows file sharing (SMB)"));
    }
    if b.len() >= 11 && b[0] == 3 && b[1] == 0 && b[5] == 0xD0 {
        return Some(Finding::of("Remote Desktop"));
    }
    None
}

fn telnet(b: &[u8]) -> Finding {
    let (mut text, mut rest) = (vec![], b);
    while let Some((first, after)) = rest.split_first() {
        // Option negotiation: IAC, a verb and an option (RFC 854).
        rest = if *first == 0xFF {
            rest.get(3..).unwrap_or_default()
        } else {
            text.push(*first);
            after
        };
    }
    let text = String::from_utf8_lossy(&text);
    let banner = text.trim_matches(|c: char| c.is_whitespace() || c.is_control());
    greeting("Telnet", Family::Telnet, &[banner], banner)
        .warns("Anything typed here, passwords too, travels unencrypted.")
}

/// Replies that mean something only as the answer to what was sent.
fn answer(b: &[u8], text: &str, port: &Port) -> Option<Finding> {
    let Hello::Send { opening } = port.hello else {
        return None;
    };
    match opening {
        // `version.bind TXT` in class CHAOS, over TCP: any reply shows it is DNS (RFC 4892).
        Opening::DnsVersion => {
            let sent = port.opening("")?;
            let reply = Reply::read(b.get(2..)?, u16::from_be_bytes([sent[2], sent[3]]))?;
            let mut texts = reply.answers.iter().filter_map(|r| match &r.value {
                Value::Text(t) => Some(tidy(t)).filter(|t| !t.is_empty()),
                _ => None,
            });
            let found = Finding::of("DNS server");
            Some(match texts.next() {
                Some(version) => found.with(format!("It says “{version}”")),
                None => found,
            })
        }
        Opening::Ldap => {
            // A sequence holding message 1, and an entry or a result.
            let id = b.iter().take(8).position(|b| *b == 2)?;
            if b[0] != 0x30 || !matches!(b.get(id + 1..)?, [1, 1, 0x64 | 0x65, ..]) {
                return None;
            }
            let found = Finding::of("Directory (LDAP)");
            // LDAP_CAP_ACTIVE_DIRECTORY_OID (MS-ADTS section 3.1.1.3.4.3.1).
            Some(if text.contains("1.2.840.113556.1.4.800") {
                found.named("Active Directory")
            } else {
                found
            })
        }
        Opening::SqlServer => {
            if b.len() <= 13 || b[0] != 4 || b[8] != 0 {
                return None;
            }
            let at = 8 + u16::from_be_bytes([b[9], b[10]]) as usize;
            let v = b.get(at..at + 4)?;
            // https://learn.microsoft.com/en-us/troubleshoot/sql/releases/download-and-install-latest-updates
            // Azure SQL Database says 12 too, so that one isn't given a year.
            let name = match v[0] {
                11 => "SQL Server 2012",
                13 => "SQL Server 2016",
                14 => "SQL Server 2017",
                15 => "SQL Server 2019",
                16 => "SQL Server 2022",
                17 => "SQL Server 2025",
                _ => "SQL Server",
            };
            let build = u16::from_be_bytes([v[2], v[3]]);
            let version = format!("Version {}.{}.{build}", v[0], v[1]);
            Some(Finding::of("Database").named(name).with(version))
        }
        Opening::Mqtt => {
            let found = Finding::of("MQTT broker");
            match b {
                [0x20, 2, _, 0, ..] => Some(found.warns(OPEN_TO_ALL)),
                [0x20, 2, _, 4 | 5, ..] => Some(found.with(ASKS)),
                [0x20, 2, _, _, ..] => Some(found),
                _ => None,
            }
        }
        Opening::Postgres => {
            let found = Finding::of("PostgreSQL database");
            match b {
                b"S" => Some(found.with("Offers TLS")),
                b"N" => Some(found.with("Doesn't offer TLS")),
                _ => None,
            }
        }
        Opening::Redis => {
            let found = Finding::of("Redis database");
            if text.starts_with("+PONG") {
                Some(found.warns(OPEN_TO_ALL))
            } else if text.starts_with("-NOAUTH") {
                Some(found.with(ASKS))
            } else {
                (text.starts_with("-DENIED")).then(|| found.with(TURNS_AWAY))
            }
        }
        Opening::Smb | Opening::Rtsp | Opening::RemoteDesktop => None,
    }
}

/// The start of an HTTP or RTSP reply, and its page's title.
struct Head {
    status: u32,
    /// By lowercased name; the first of each.
    fields: HashMap<String, String>,
    title: Option<String>,
}

impl Head {
    fn read(text: &str) -> Option<Head> {
        let text = text.replace("\r\n", "\n");
        let (head, page) = text.split_once("\n\n").unwrap_or((&text, ""));
        let mut lines = head.split('\n').filter(|l| !l.is_empty());
        let status = lines.next()?.split(' ').filter(|w| !w.is_empty()).nth(1)?;
        let status = status.parse().ok()?;
        let mut fields = HashMap::new();
        for (name, value) in lines.filter_map(|l| l.split_once(':')) {
            let value = || value.trim().to_string();
            fields.entry(name.to_lowercase()).or_insert_with(value);
        }
        Some(Head {
            status,
            fields,
            title: title(page),
        })
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }
}

fn title(page: &str) -> Option<String> {
    let lower = page.to_ascii_lowercase();
    let tag = lower.find("<title")?;
    let open = tag + lower[tag..].find('>')? + 1;
    let close = open + lower[open..].find("</title")?;
    Some(page[open..close].trim().to_string())
}
