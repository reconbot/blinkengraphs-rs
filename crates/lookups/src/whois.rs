//! Registration details from whois (RFC 3912), for the registries without RDAP. The standard says
//! nothing of what a reply looks like, so this reads the layouts the registries of such TLDs were
//! seen to use (spec `rules/domain.md`).

use crate::{
    Checks, Day, host_name,
    registration::{Reading, Registration, name_servers},
    tidy,
};
use serde::Serialize;

/// IANA's own server, which names the one for a TLD.
pub const ROOT: &str = "whois.iana.org";
pub const PORT: u16 = 43;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum Server {
    At { host: String },
    None,
    Unanswered,
}

impl Server {
    /// The server IANA's reply for a TLD names.
    pub fn read(reply: &str) -> Server {
        let mut known = false;
        for line in lines(reply) {
            let Content::Pair(key, value) = line.content else {
                continue;
            };
            if key == "whois"
                && let Some(host) = host(value)
            {
                return Server::At { host };
            }
            known |= key == "domain";
        }
        if known {
            Server::None
        } else {
            Server::Unanswered
        }
    }
}

/// What to send, or `None` for a name that isn't one: a line break would start another question.
pub fn query(name: &str, server: &str) -> Option<String> {
    if name.is_empty() || name.len() > 253 || !name.bytes().all(is_host_byte) {
        return None;
    }
    Some(match server {
        // Without it, only the status.
        "whois.denic.de" => format!("-T dn {name}\r\n"),
        // Else in Japanese.
        "whois.jprs.jp" => format!("{name}/e\r\n"),
        _ => format!("{name}\r\n"),
    })
}

pub fn read(reply: &str, domain: &str) -> Reading {
    let mut reader = Reader {
        domain: host_name(domain),
        ..Default::default()
    };
    for line in lines(reply) {
        reader.take(line);
    }
    let free = ["available", "free", "no object found"];
    if reader.states.iter().any(|s| free.contains(&s.as_str())) {
        return Reading::Missing;
    }
    if let Some(found) = reader.registration() {
        return Reading::Found(found);
    }
    let plain = reply.to_lowercase();
    if ABSENT.iter().any(|a| plain.contains(a)) {
        Reading::Missing
    } else {
        Reading::Withheld
    }
}

const ABSENT: [&str; 14] = [
    "not found",
    "no match",
    "no entries",
    "no data",
    "no object",
    "no record",
    "no such domain",
    "nothing found",
    "does not exist",
    "not registered",
    "not been registered",
    "no found",
    "not known",
    "no information available",
];

enum Content<'a> {
    Blank,
    Pair(String, &'a str),
    Text(&'a str),
}

struct Line<'a> {
    content: Content<'a>,
    is_indented: bool,
}

fn lines(reply: &str) -> impl Iterator<Item = Line<'_>> {
    reply.split('\n').filter_map(|raw| {
        let text = raw.trim_matches(|c: char| c.is_whitespace() || c == '*');
        if text.starts_with(['%', '#']) {
            return None;
        }
        Some(Line {
            content: if text.is_empty() {
                Content::Blank
            } else {
                content(text)
            },
            is_indented: raw.starts_with([' ', '\t']),
        })
    })
}

fn content(text: &str) -> Content<'_> {
    // `[Name Server]   ns1.example`, or with `p. ` before it, as Japan's does.
    let mut chars = text.chars();
    chars.next();
    let bare = chars.as_str().strip_prefix(". ").unwrap_or(text);
    let bare = if bare.starts_with('[') { bare } else { text };
    if let Some((name, value)) = bare.strip_prefix('[').and_then(|b| b.split_once(']')) {
        return Content::Pair(key(name), value.trim());
    }
    match text.split_once(':') {
        // A web address has a colon too.
        Some((name, value)) if !value.starts_with("//") => Content::Pair(key(name), value.trim()),
        _ => Content::Text(text),
    }
}

/// `Registry-Expiry  Date....` as `registry expiry date`.
fn key(text: &str) -> String {
    let text = text.to_lowercase();
    let words = text.split(|c: char| c.is_whitespace() || c == '-' || c == '.');
    let words: Vec<&str> = words.filter(|w| !w.is_empty()).collect();
    words.join(" ")
}

fn host(text: &str) -> Option<String> {
    let name = host_name(text.split_whitespace().next()?);
    let last = name.rsplit('.').next().unwrap_or("");
    // Uzbekistan fills empty places with `not.defined.`
    (name.contains('.')
        && name.len() <= 253
        && name.bytes().all(is_host_byte)
        && name != "not.defined"
        && !last.bytes().all(|b| b.is_ascii_digit()))
    .then_some(name)
}

fn is_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._".contains(&b)
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// The day in `2027-02-23`, `20270223`, `2027. 02. 23.`, `23/02/2027`, `23-Feb-2027`,
/// `2027-Feb-23`, `Tue Feb 23 2027` or `23rd February 2027`. Where only numbers say it, the day
/// comes before the month.
pub fn date(text: &str) -> Option<Day> {
    let text: String = text.chars().take(60).collect();
    let (mut numbers, mut month): (Vec<&str>, Option<&str>) = (vec![], None);
    let mut rest = text.as_str();
    while let Some(c) = rest.chars().next()
        && numbers.len() < 3
    {
        let same = |x: char| {
            if c.is_ascii_digit() {
                x.is_ascii_digit()
            } else {
                x.is_ascii_alphabetic()
            }
        };
        let end = rest.find(|x| !same(x)).unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        if word.is_empty() {
            rest = &rest[c.len_utf8()..];
            continue;
        }
        rest = after;
        if c.is_ascii_digit() {
            numbers.push(word);
            if numbers.len() == 1 && word.len() == 8 {
                break;
            }
        } else if month.is_none() {
            let start = word.get(..3).unwrap_or(word).to_lowercase();
            month = MONTHS.into_iter().find(|m| *m == start);
        }
    }
    let named = month.and_then(|m| MONTHS.iter().position(|n| *n == m));
    let number = |s: &str| s.parse::<i64>().ok();
    let (y, m, d) = match (numbers[..].as_ref(), named) {
        ([all], _) | ([all, ..], _) if all.len() == 8 => {
            (&all[..4], number(&all[4..6])?, &all[6..])
        }
        ([a, b, ..], Some(m)) => {
            let (y, d) = if a.len() == 4 { (a, b) } else { (b, a) };
            (*y, m as i64 + 1, *d)
        }
        ([a, m, b], None) => {
            let (y, d) = if a.len() == 4 { (a, b) } else { (b, a) };
            (*y, number(m)?, *d)
        }
        _ => return None,
    };
    if y.len() != 4 || d.len() > 2 {
        return None;
    }
    Day::new(number(y)?, m, number(d)?)
}

/// Takes a reply a line at a time. Many registries set the parts of a reply under headings, where
/// the same word means something else: a contact has a `created` and a `status` of its own.
#[derive(Default)]
struct Reader {
    domain: String,
    registrar: Option<String>,
    registered: Option<Day>,
    expires: Option<Day>,
    servers: Vec<String>,
    states: Vec<String>,
    heading: String,
    has_lines: bool,
    /// The registrar is a handle, such as `MARK-0292`, and its name may follow.
    is_handle: bool,
    has_domain: bool,
}

impl Reader {
    fn registration(mut self) -> Option<Registration> {
        if self.registrar.is_none()
            && self.registered.is_none()
            && self.expires.is_none()
            && self.servers.is_empty()
            && self.states.is_empty()
        {
            return None;
        }
        self.servers.sort();
        self.servers.dedup();
        let mut status: Vec<String> = vec![];
        for s in self.states {
            // Belgium's way to say that it is registered.
            if s != "not available" && !status.contains(&s) {
                status.push(s);
            }
        }
        status.truncate(Checks::get().limits.status);
        Some(Registration {
            registrar: self.registrar.map(|r| tidy(&r)),
            registered: self.registered,
            expires: self.expires,
            name_servers: name_servers(self.servers),
            status: status.iter().map(|s| tidy(s)).collect(),
        })
    }

    fn take(&mut self, line: Line) {
        match line.content {
            Content::Blank => {
                // Some leave a line empty below the heading itself.
                if self.has_lines {
                    self.begin(String::new());
                }
            }
            Content::Pair(key, "") => self.begin(key),
            Content::Pair(key, value) => {
                self.has_domain |= key.starts_with("domain");
                // A block that starts with one of these is about that party. Further down they
                // are only fields of the domain.
                if self.has_domain && !self.has_lines && self.heading.is_empty() {
                    if ["person", "role", "contact", "organization"].contains(&key.as_str()) {
                        self.heading = "contact".into();
                    }
                    if key == "registrar" {
                        self.heading = key.clone();
                        self.is_handle = self.registrar.is_none();
                    }
                }
                // A contact's own, wherever they stand.
                if ["nic hdl", "nic hdl br", "organization loc"].contains(&key.as_str())
                    && self.heading.is_empty()
                {
                    self.heading = "contact".into();
                }
                self.has_lines = true;
                self.pair(&key, value);
            }
            // A rule drawn below a heading.
            Content::Text(text) if !text.contains(char::is_alphanumeric) => {}
            Content::Text(text) => {
                let lower = text.to_lowercase();
                let words: Vec<&str> = lower.split_whitespace().collect();
                if !line.is_indented
                    && words.len() <= 5
                    && !(self.lists_servers() && host(text).is_some())
                    && !text.contains(char::is_numeric)
                {
                    return self.begin(words.join(" "));
                }
                self.has_lines = true;
                self.sentence(&lower);
                if self.lists_servers()
                    && words
                        .get(1)
                        .is_none_or(|w| w.starts_with(|c: char| c == '(' || c.is_ascii_digit()))
                {
                    self.add_server(text);
                }
                if self.heading == "registrar" && self.registrar.is_none() {
                    self.registrar = name(text);
                }
                if self.heading == "domain status" {
                    self.add_status(text);
                }
            }
        }
    }

    fn begin(&mut self, heading: String) {
        self.heading = heading;
        self.has_lines = false;
    }

    fn is_under(&self, any: &[&str]) -> bool {
        any.iter().any(|h| self.heading.contains(h))
    }

    fn lists_servers(&self) -> bool {
        self.is_under(&[
            "name server",
            "nameserver",
            "nserver",
            "domain server",
            "dns server",
        ])
    }

    /// Beneath the heading of a person or a company, not of the domain.
    fn is_of_party(&self) -> bool {
        self.is_under(&[
            "registrant",
            "contact",
            "holder",
            "owner",
            "admin",
            "tech",
            "registrar",
        ])
    }

    fn pair(&mut self, key: &str, value: &str) {
        match key {
            "registrar"
            | "registrar name"
            | "sponsoring registrar"
            | "current registrar"
            | "current registar"
            | "authorized agency"
            | "registration service provider" => {
                self.registrar = self.registrar.take().or_else(|| name(value));
            }
            "name" | "organization" | "organization name" => {
                if self.heading == "registrar" {
                    let old = self.registrar.take();
                    self.registrar = if self.is_handle {
                        name(value).or(old)
                    } else {
                        old.or_else(|| name(value))
                    };
                    self.is_handle = false;
                } else if self.lists_servers() {
                    self.add_server(value);
                }
            }
            "creation date"
            | "created on"
            | "registered on"
            | "registered date"
            | "created date"
            | "registration date"
            | "registration time"
            | "record created"
            | "domain record activated"
            | "domain created"
            | "domain name commencement date"
            | "assigned" => self.register(value),
            "created" | "registered" if !self.is_of_party() => self.register(value),
            "registry expiry date"
            | "registrar registration expiration date"
            | "expiry date"
            | "expiration date"
            | "expire date"
            | "expires on"
            | "expiration time"
            | "paid till"
            | "valid until"
            | "validity"
            | "domain expires" => self.expire(value),
            "expires" | "expire" if !self.is_of_party() => self.expire(value),
            "name server" | "name servers" | "nameserver" | "nserver" => self.add_server(value),
            "dns" | "hostname" | "host name" => {
                // Denmark's `DNS` is the domain itself.
                if (self.lists_servers() || key == "dns")
                    && host(value).as_ref() != Some(&self.domain)
                {
                    self.add_server(value);
                }
            }
            "domain status" | "registration status" | "domain state" | "lock status" => {
                self.add_status(value);
            }
            "status" | "state" if !self.is_of_party() => self.add_status(value),
            "created" | "registered" | "expires" | "expire" | "status" | "state" => {}
            // The time after the date holds a colon.
            _ => self.sentence(key),
        }
    }

    fn register(&mut self, value: &str) {
        self.registered = self.registered.or_else(|| date(value));
    }

    fn expire(&mut self, value: &str) {
        self.expires = self.expires.or_else(|| date(value));
    }

    /// `Registered on 30th April 2003 at 00:00`, as Guernsey has it, or Taiwan's `Record expires
    /// on 2027-02-23`.
    fn sentence(&mut self, text: &str) {
        let registered = text.strip_prefix("registered on ");
        if let Some(day) = registered.or_else(|| text.strip_prefix("record created on ")) {
            self.register(day);
        }
        if let Some(day) = text.strip_prefix("record expires on ") {
            self.expire(day);
        }
    }

    fn add_server(&mut self, server: &str) {
        self.servers.extend(host(server));
    }

    /// `clientHold https://icann.org/epp#clientHold` as RDAP words it, `client hold`.
    fn add_status(&mut self, status: &str) {
        for part in before_link(status).split(',') {
            let (mut words, mut was_lower) = (String::new(), false);
            for c in part.chars() {
                if c.is_uppercase() && was_lower {
                    words.push(' ');
                }
                was_lower = c.is_lowercase();
                if c == '_' {
                    words.push(' ');
                } else {
                    words.extend(c.to_lowercase());
                }
            }
            if words.contains(char::is_alphabetic) {
                self.states.push(words.trim().to_string());
            }
        }
    }
}

/// Without the web address some put after it.
fn before_link(text: &str) -> &str {
    text.split("http").next().unwrap_or(text)
}

fn name(text: &str) -> Option<String> {
    let name = before_link(text).trim_matches(|c: char| c.is_whitespace() || c == '(');
    (!name.is_empty()).then(|| name.to_string())
}
