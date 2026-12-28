use crate::{Ask, Checks, RecordType, Value};
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Server {
    pub host: String,
    pub preference: u16,
}

/// Where a domain's mail goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum Route {
    /// Most preferred first.
    Servers {
        servers: Vec<Server>,
    },
    /// `MX 0 .` (RFC 7505): the domain takes no mail, on purpose.
    Refused,
    /// No MX, so mail goes to the domain's own address (RFC 5321 section 5.1).
    Itself,
    Unanswered,
}

impl Route {
    pub fn read(domain: &str, ask: Ask) -> Route {
        let answer = ask(domain, RecordType::Mx);
        if answer.failed() {
            return Route::Unanswered;
        }
        let mut servers: Vec<Server> = answer
            .records()
            .iter()
            .filter_map(|r| match &r.value {
                Value::Mail { preference, host } => Some(Server {
                    host: host.clone(),
                    preference: *preference,
                }),
                _ => None,
            })
            .collect();
        if servers.is_empty() {
            return Route::Itself;
        }
        servers.retain(|s| !s.host.is_empty());
        if servers.is_empty() {
            return Route::Refused;
        }
        servers.sort_by(|a, b| (a.preference, &a.host).cmp(&(b.preference, &b.host)));
        servers.truncate(Checks::get().limits.servers);
        Route::Servers { servers }
    }
}

/// What one mail server did on port 25.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerReading {
    Greeted {
        encrypts: bool,
    },
    /// It answered, but not as a mail server that would take mail from this address.
    TurnedAway,
    Refused,
    Silent,
    NoAddress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reach", rename_all = "kebab-case")]
pub enum Reach {
    All,
    Some {
        down: usize,
    },
    /// Nothing answered, and neither did a mail server known to be up: many networks block port
    /// 25.
    NetworkBlocks,
    None,
}

impl Reach {
    /// `control` is whether a mail server known to be up answered; it is asked only when none
    /// did.
    pub fn judge(readings: &[ServerReading], control: bool) -> Reach {
        use ServerReading::*;
        let up = |r: &&ServerReading| matches!(r, Greeted { .. } | TurnedAway);
        match readings.len() - readings.iter().filter(up).count() {
            0 => Reach::All,
            down if down < readings.len() => Reach::Some { down },
            // A missing address is the domain's own fault, whatever the network does.
            _ if control || readings.iter().all(|r| *r == NoAddress) => Reach::None,
            _ => Reach::NetworkBlocks,
        }
    }
}

/// A reply as SMTP frames it (RFC 5321 section 4.2.1): `250-more` lines, then `250 last`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtpReply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl SmtpReply {
    /// `None` until the whole reply is in. A lone LF ends a line too.
    pub fn read(text: &str) -> Option<SmtpReply> {
        let mut lines = vec![];
        for line in text.split_inclusive('\n') {
            let line = line.strip_suffix('\n')?;
            let line = line.strip_suffix('\r').unwrap_or(line);
            let code = line.get(..3)?;
            if !code.bytes().all(|c| c.is_ascii_digit()) || code.starts_with('0') {
                return None;
            }
            lines.push(line.chars().skip(4).collect());
            if line.chars().nth(3) != Some('-') {
                let code = code.parse().ok()?;
                return Some(SmtpReply { code, lines });
            }
        }
        None
    }

    /// In the reply to EHLO (RFC 3207).
    pub fn offers_starttls(&self) -> bool {
        self.lines
            .iter()
            .skip(1)
            .any(|l| l.to_uppercase().starts_with("STARTTLS"))
    }
}
