use crate::printable;
use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};
use unicode_general_category::{GeneralCategory::*, get_general_category};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    Ns = 2,
    Cname = 5,
    Soa = 6,
    Ptr = 12,
    Mx = 15,
    Txt = 16,
    Aaaa = 28,
    Srv = 33,
    Dnskey = 48,
    Spf = 99,
    Caa = 257,
}

impl RecordType {
    pub const ALL: [RecordType; 12] = {
        use RecordType::*;
        [A, Ns, Cname, Soa, Ptr, Mx, Txt, Aaaa, Srv, Dnskey, Spf, Caa]
    };

    fn from_code(code: u16) -> Option<RecordType> {
        Self::ALL.into_iter().find(|t| *t as u16 == code)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Value {
    Address(String),
    /// What an NS, CNAME or PTR record points to.
    Host(String),
    Mail {
        preference: u16,
        host: String,
    },
    Text(String),
    Authority {
        primary: String,
        serial: u32,
    },
    Issuer {
        tag: String,
        value: String,
    },
    Service {
        priority: u16,
        port: u16,
        host: String,
    },
    /// A DNSSEC key, which only has to be there.
    Key,
}

impl Value {
    /// As it is shown.
    pub fn shown(&self) -> String {
        match self {
            Value::Address(s) | Value::Host(s) => s.clone(),
            Value::Text(s) => printable(s, 4096, 1),
            Value::Mail { host, .. } if host.is_empty() => "Takes no mail".into(),
            Value::Mail { preference, host } => format!("{preference} {host}"),
            Value::Authority { primary, serial } => format!("{primary}, version {serial}"),
            Value::Issuer { tag, value } => printable(&format!("{tag} {value}"), 1024, 40),
            Value::Service { port, host, .. } => format!("{host}:{port}"),
            Value::Key => "DNSSEC key".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Lowercased, without the root dot.
    pub name: String,
    pub kind: RecordType,
    pub ttl: u32,
    pub value: Value,
}

/// A question's outcome. Silence is kept apart from "there is none": a bad network must not read
/// as a domain without SPF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Records(Vec<Record>),
    None,
    Failed,
}

impl Answer {
    pub fn failed(&self) -> bool {
        *self == Answer::Failed
    }

    pub fn records(&self) -> &[Record] {
        match self {
            Answer::Records(r) => r,
            _ => &[],
        }
    }

    pub fn texts(&self) -> Vec<&str> {
        self.records()
            .iter()
            .filter_map(|r| match &r.value {
                Value::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect()
    }
}

/// Asks the system's resolver, and waits. Called from several threads at once.
pub type Ask<'a> = &'a (dyn Fn(&str, RecordType) -> Answer + Sync);

/// Sends one query to a server, over TCP so that nothing is cut; `None` when no whole reply came.
pub type Exchange<'a> = &'a (dyn Fn(&str, &Question) -> Option<Reply> + Sync);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub kind: RecordType,
    /// For a resolver, which finds the answer; a zone's own server is to answer for itself.
    pub recursive: bool,
    /// Answer even what fails DNSSEC (RFC 4035 section 3.2.2).
    pub unchecked: bool,
}

impl Question {
    pub fn new(name: &str, kind: RecordType) -> Self {
        Question {
            name: name.into(),
            kind,
            recursive: false,
            unchecked: false,
        }
    }

    pub fn recursive(name: &str, kind: RecordType) -> Self {
        Question {
            recursive: true,
            ..Self::new(name, kind)
        }
    }

    /// The message that asks it; `None` for a name DNS can't carry.
    pub fn message(&self, id: u16) -> Option<Vec<u8>> {
        // RD, then AD, which asks a resolver to say whether it checked (RFC 6840 section 5.7),
        // and CD.
        let (rd, ad) = if self.recursive { (0x01, 0x20) } else { (0, 0) };
        let cd = if self.unchecked { 0x10 } else { 0 };
        let mut out = id.to_be_bytes().to_vec();
        out.extend([rd, ad | cd, 0, 1, 0, 0, 0, 0, 0, 0]);
        let name = host_name(&self.name);
        if name.len() > 253 {
            return None;
        }
        for label in name.split('.') {
            if !(1..=63).contains(&label.len()) {
                return None;
            }
            out.push(label.len() as u8);
            out.extend(label.bytes());
        }
        out.push(0);
        out.extend((self.kind as u16).to_be_bytes());
        out.extend([0, 1]);
        Some(out)
    }
}

/// Lowercased, without the root dot.
pub fn host_name(s: &str) -> String {
    let s = s.to_lowercase();
    s.strip_suffix('.').map(str::to_string).unwrap_or(s)
}

/// One DNS message (RFC 1035).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u8,
    /// The server speaks for the zone; one that doesn't is lame.
    pub authoritative: bool,
    /// A resolver checked its DNSSEC signatures, and they hold.
    pub authentic: bool,
    /// Cut to fit a datagram: ask again over TCP.
    pub truncated: bool,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
}

impl Reply {
    /// `None` unless it is a whole reply to `id`.
    pub fn read(message: &[u8], id: u16) -> Option<Reply> {
        let mut r = Reader {
            message,
            at: 0,
            end: message.len(),
        };
        if r.u16()? != id {
            return None;
        }
        let flags = r.u16()?;
        if flags & 0x8000 == 0 {
            return None;
        }
        let (questions, answers, authority, _) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
        for _ in 0..questions {
            r.name()?;
            r.bytes(4)?;
        }
        let truncated = flags & 0x0200 != 0;
        let mut section = |count: u16| {
            let mut records = Vec::new();
            for _ in 0..count {
                match r.record() {
                    Some(record) => records.extend(record),
                    // A truncated message may stop inside a record; what came before it stands.
                    None if truncated => break,
                    None => return None,
                }
            }
            Some(records)
        };
        Some(Reply {
            code: (flags & 0xF) as u8,
            authoritative: flags & 0x0400 != 0,
            authentic: flags & 0x0020 != 0,
            truncated,
            answers: section(answers)?,
            authority: section(authority)?,
        })
    }

    /// It says what there is, or that there is nothing (RFC 2308).
    pub fn is_answer(&self) -> bool {
        !self.truncated && matches!(self.code, 0 | 3)
    }
}

struct Reader<'a> {
    message: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.message[..self.end].get(self.at..self.at + n)?;
        self.at += n;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.bytes(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.bytes(4)?.try_into().unwrap()))
    }

    fn name(&mut self) -> Option<String> {
        let (mut labels, mut from, mut after, mut size) = (Vec::new(), self.at, None, 1);
        loop {
            let length = *self.message.get(from)? as usize;
            if length == 0 {
                self.at = after.unwrap_or(from + 1);
                return Some(host_name(&labels.join(".")));
            }
            if length & 0xC0 == 0xC0 {
                let to = (length & 0x3F) << 8 | *self.message.get(from + 1)? as usize;
                // Only backwards, so a loop can't be followed.
                if to >= from {
                    return None;
                }
                after = after.or(Some(from + 2));
                from = to;
            } else {
                size += 1 + length;
                // Section 2.3.4. Pointers let a short message spell far longer names, thousands
                // of times over.
                if length >= 64 || size > 255 {
                    return None;
                }
                labels.push(label(self.message.get(from + 1..from + 1 + length)?));
                from += 1 + length;
            }
        }
    }

    /// `Some(None)` for a record of a type nothing here reads, or whose data is malformed.
    fn record(&mut self) -> Option<Option<Record>> {
        let name = self.name()?;
        let (kind, _, ttl, length) = (self.u16()?, self.u16()?, self.u32()?, self.u16()?);
        let at = self.at;
        self.bytes(length as usize)?;
        let mut data = Reader {
            message: self.message,
            at,
            end: self.at,
        };
        Some(RecordType::from_code(kind).and_then(|kind| {
            Some(Record {
                name,
                kind,
                ttl,
                value: data.value(kind)?,
            })
        }))
    }

    fn value(&mut self, kind: RecordType) -> Option<Value> {
        Some(match kind {
            RecordType::A => {
                let b: [u8; 4] = self.bytes(4)?.try_into().unwrap();
                Value::Address(Ipv4Addr::from(b).to_string())
            }
            RecordType::Aaaa => {
                let b: [u8; 16] = self.bytes(16)?.try_into().unwrap();
                Value::Address(Ipv6Addr::from(b).to_string())
            }
            RecordType::Ns | RecordType::Cname | RecordType::Ptr => Value::Host(self.name()?),
            RecordType::Mx => Value::Mail {
                preference: self.u16()?,
                host: self.name()?,
            },
            RecordType::Dnskey => Value::Key,
            RecordType::Txt | RecordType::Spf => Value::Text(self.strings()?),
            RecordType::Soa => {
                let primary = self.name()?;
                self.name()?;
                Value::Authority {
                    primary,
                    serial: self.u32()?,
                }
            }
            RecordType::Caa => {
                self.bytes(1)?;
                let n = self.bytes(1)?[0] as usize;
                let tag = String::from_utf8_lossy(self.bytes(n)?).to_lowercase();
                let value = self.bytes(self.end - self.at)?;
                Value::Issuer {
                    tag,
                    value: String::from_utf8_lossy(value).into(),
                }
            }
            RecordType::Srv => {
                let (priority, _, port) = (self.u16()?, self.u16()?, self.u16()?);
                Value::Service {
                    priority,
                    port,
                    host: self.name()?,
                }
            }
        })
    }

    /// A TXT record's strings, joined with nothing between, as SPF, DKIM and DMARC all read them.
    fn strings(&mut self) -> Option<String> {
        let mut out = Vec::new();
        while self.at < self.end {
            let n = self.bytes(1)?[0] as usize;
            out.extend(self.bytes(n)?);
        }
        Some(String::from_utf8_lossy(&out).into())
    }
}

/// A label may hold any byte; one that doesn't print would only disguise the name.
fn label(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| match get_general_category(c) {
            Control | Format | LineSeparator | ParagraphSeparator | SpaceSeparator | Unassigned
            | PrivateUse => '\u{FFFD}',
            _ => c,
        })
        .collect()
}

/// The domain a name belongs to: the nearest name at or above it that is a DNS zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum Zone {
    Zone { zone: String },
    Missing,
    Unanswered,
}

impl Zone {
    pub fn find(host: &str, ask: Ask) -> Zone {
        for name in and_above(&host_name(host)) {
            match ask(&name, RecordType::Soa) {
                Answer::Failed => return Zone::Unanswered,
                // An alias answers with its destination's SOA, under that name.
                Answer::Records(r)
                    if r.iter()
                        .any(|r| r.kind == RecordType::Soa && r.name == name) =>
                {
                    return Zone::Zone { zone: name };
                }
                _ => {}
            }
        }
        Zone::Missing
    }
}

/// The name, then each above it, but no top-level domain: that is a zone too, but not a domain
/// anybody looks up.
fn and_above(name: &str) -> impl Iterator<Item = String> {
    let labels: Vec<String> = name
        .split('.')
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    (0..labels.len().saturating_sub(1)).map(move |i| labels[i..].join("."))
}

/// Reads a name's TXT records whole. A resolver on the way may cut a long set to fit one datagram
/// without marking it cut. The zone's own name servers, asked over TCP, send all of it.
pub mod whole {
    use super::*;
    use std::{collections::HashSet, sync::mpsc, time::Duration};

    const SERVERS_TRIED: usize = 2;
    /// How long the resolver may lag behind the name servers. Some drop a long set, and the
    /// system then says nothing for as long as it is given.
    const PATIENCE: Duration = Duration::from_secs(1);

    type SharedAsk = std::sync::Arc<dyn Fn(&str, RecordType) -> Answer + Send + Sync>;
    type SharedExchange = std::sync::Arc<dyn Fn(&str, &Question) -> Option<Reply> + Send + Sync>;

    /// Everything but a TXT question goes to the system's resolver alone.
    pub fn answer(
        ask: &SharedAsk,
        exchange: &SharedExchange,
        name: &str,
        kind: RecordType,
    ) -> Answer {
        if kind != RecordType::Txt || holds_one_record(name) {
            return ask(name, kind);
        }
        // Threads of their own, since a system lookup can't be cancelled and may outlive this.
        let (sender, system) = mpsc::channel();
        {
            let (ask, name) = (ask.clone(), name.to_string());
            std::thread::spawn(move || sender.send(ask(&name, RecordType::Txt)));
        }
        let (sender, whole) = mpsc::channel();
        {
            let (ask, exchange, name) = (ask.clone(), exchange.clone(), name.to_string());
            std::thread::spawn(move || sender.send(authoritative(&*ask, &*exchange, &name)));
        }
        let whole = whole.recv().ok().flatten();
        let system = if whole.as_ref().is_some_and(|w| !w.is_empty()) {
            system.recv_timeout(PATIENCE).unwrap_or(Answer::Failed)
        } else {
            system.recv().unwrap_or(Answer::Failed)
        };
        choose(system, whole)
    }

    /// These names hold one record each, and most DKIM names tried are guesses.
    fn holds_one_record(name: &str) -> bool {
        ["_dmarc.", "_mta-sts.", "_smtp._tls."]
            .iter()
            .any(|p| name.starts_with(p))
            || name.contains("._domainkey.")
    }

    /// The resolver's answer stands where it holds something the name servers don't: a network
    /// can answer for a domain differently inside.
    pub fn choose(system: Answer, whole: Option<Vec<Record>>) -> Answer {
        let Some(whole) = whole.filter(|w| !w.is_empty()) else {
            return system;
        };
        let whole = Answer::Records(whole);
        let all: HashSet<&str> = whole.texts().into_iter().collect();
        if system.texts().iter().all(|t| all.contains(t)) {
            whole
        } else {
            system
        }
    }

    fn authoritative(ask: Ask, exchange: Exchange, name: &str) -> Option<Vec<Record>> {
        for server in servers(ask, name).iter().take(SERVERS_TRIED) {
            let Some(reply) = exchange(server, &Question::new(name, RecordType::Txt)) else {
                continue;
            };
            if reply.authoritative && reply.code == 0 && !reply.truncated {
                let texts = reply.answers.into_iter();
                return Some(texts.filter(|r| r.kind == RecordType::Txt).collect());
            }
        }
        None
    }

    /// Of the closest zone above the name, or the name's own.
    fn servers(ask: Ask, name: &str) -> Vec<String> {
        for zone in and_above(&host_name(name)) {
            let mut found: Vec<String> = ask(&zone, RecordType::Ns)
                .records()
                .iter()
                .filter(|r| r.name == zone && r.kind == RecordType::Ns)
                .filter_map(|r| match &r.value {
                    Value::Host(h) if !h.is_empty() => Some(h.clone()),
                    _ => None,
                })
                .collect();
            if !found.is_empty() {
                found.sort();
                return found;
            }
        }
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever a server sends, reading it ends without a panic (spec `rules/lookups.md`,
    /// "Every reader is fuzzed").
    #[test]
    fn a_damaged_reply_never_panics() {
        let mut whole = Question::new("a.test", RecordType::Mx).message(7).unwrap();
        whole[2] = 0x80;
        whole[7] = 9;
        let name = [0xC0, 12];
        for (kind, data) in [
            (RecordType::Mx, vec![0, 5, 1, b'b', 0xC0, 12]),
            (RecordType::Txt, vec![2, b'h', b'i', 1, b'!']),
            (RecordType::A, vec![192, 0, 2, 1]),
            (RecordType::Aaaa, [0x20, 1, 0xD, 0xB8].repeat(4)),
            (
                RecordType::Caa,
                vec![0, 5, b'i', b's', b's', b'u', b'e', b'x'],
            ),
            (RecordType::Srv, vec![0, 1, 0, 0, 1, 0xD1, 0xC0, 12]),
            (RecordType::Soa, vec![0xC0, 12, 0xC0, 12, 0, 0, 0, 1]),
            (RecordType::Ns, name.to_vec()),
            (RecordType::Dnskey, vec![1]),
        ] {
            whole.extend(name);
            whole.extend((kind as u16).to_be_bytes());
            whole.extend([0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            whole.extend(data);
        }
        assert_eq!(Reply::read(&whole, 7).unwrap().answers.len(), 9);

        let mut seed = 0x2545_F491_4F6C_DD1D_u64;
        let mut random = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize % below
        };
        for _ in 0..100_000 {
            let mut m = whole.clone();
            for _ in 0..1 + random(4) {
                let at = random(m.len());
                m[at] = random(256) as u8;
            }
            m.truncate(1 + random(m.len()));
            Reply::read(&m, 7);
        }
    }
}
