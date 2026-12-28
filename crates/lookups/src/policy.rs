//! What a domain asks of the servers that send mail to it: encryption (MTA-STS, RFC 8461) and
//! reports of where it failed (TLS-RPT, RFC 8460).

use crate::{Ask, RecordType, host_name, tag, tags};
use serde::{Serialize, Serializer};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Enforce,
    Testing,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MtaSts {
    pub mode: Mode,
    /// Mail server names, `*.` standing for one label.
    pub servers: Vec<String>,
    /// The domain's mail servers the policy leaves out. Senders that enforce it skip them.
    pub missing: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum Reading {
    Found(MtaSts),
    None,
    /// The DNS record breaks section 3.1, or there are two; senders act as if there were none.
    BadRecord,
    /// The record is there, but its policy can't be used.
    NoPolicy {
        why: Failure,
    },
    Unanswered,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    Unreachable,
    BadCertificate,
    /// Redirects aren't followed (section 3.3), so they land here too.
    Status(u16),
    Invalid,
}

impl Serialize for Failure {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Failure::Unreachable => s.serialize_str("unreachable"),
            Failure::BadCertificate => s.serialize_str("bad-certificate"),
            Failure::Status(n) => s.collect_str(&format_args!("status {n}")),
            Failure::Invalid => s.serialize_str("invalid"),
        }
    }
}

/// Where the policy of a domain is, always.
pub fn url(domain: &str) -> String {
    format!("https://mta-sts.{domain}/.well-known/mta-sts.txt")
}

/// `mail`: the domain's mail servers. `fetch` gets the policy file's text.
pub fn read(
    domain: &str,
    mail: &[String],
    ask: Ask,
    fetch: impl FnOnce(&str) -> Result<String, Failure>,
) -> Reading {
    let answer = ask(&format!("_mta-sts.{domain}"), RecordType::Txt);
    if answer.failed() {
        return Reading::Unanswered;
    }
    // Others are discarded; if one record isn't left, there is no policy (section 3.1).
    let mut records = answer.texts();
    records.retain(|r| r.starts_with("v=STSv1"));
    match records[..] {
        [] => return Reading::None,
        [record] if is_record(record) => {}
        _ => return Reading::BadRecord,
    }
    match fetch(&url(domain)).map(|text| MtaSts::new(&text, mail)) {
        Ok(Some(policy)) => Reading::Found(policy),
        Ok(None) => Reading::NoPolicy {
            why: Failure::Invalid,
        },
        Err(why) => Reading::NoPolicy { why },
    }
}

fn is_record(record: &str) -> bool {
    let tags = tags(record);
    tags.first().is_some_and(|(n, v)| n == "v" && *v == "STSv1")
        && tag(&tags, "id").is_some_and(|id| {
            (1..=32).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric())
        })
}

impl MtaSts {
    /// The policy file (section 3.2); `None` when senders would reject it.
    fn new(text: &str, mail: &[String]) -> Option<MtaSts> {
        let (mut fields, mut servers): (Vec<(&str, &str)>, _) = (vec![], vec![]);
        for line in text.split(['\n', '\r']).filter(|l| !l.is_empty()) {
            let (name, value) = line.split_once(':')?;
            if name == "mx" {
                servers.push(host_name(value.trim()));
            } else {
                fields.push((name, value.trim()));
            }
        }
        // Of a repeated field only the first counts, except `mx`.
        let field = |name| fields.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        let mode = match field("mode")? {
            "enforce" => Mode::Enforce,
            "testing" => Mode::Testing,
            "none" => Mode::None,
            _ => return None,
        };
        let age: u64 = field("max_age")?.parse().ok()?;
        if field("version") != Some("STSv1")
            || age > 31_557_600
            || (mode != Mode::None && servers.is_empty())
        {
            return None;
        }
        let missing = mail
            .iter()
            .map(|m| host_name(m))
            .filter(|m| mode != Mode::None && !servers.iter().any(|s| matches(s, m)))
            .collect();
        Some(MtaSts {
            mode,
            servers,
            missing,
        })
    }
}

/// Section 4.1: a wildcard stands for the whole leftmost label and nothing more.
fn matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(rest) => host.split_once('.').is_some_and(|(_, h)| h == rest),
        None => pattern == host,
    }
}

/// Where senders report encryption that failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum TlsReports {
    Found {
        to: Vec<String>,
    },
    None,
    /// The record names nowhere to report to, or there are two, which count as none (section 3).
    BadRecord,
    Unanswered,
}

impl TlsReports {
    pub fn read(domain: &str, ask: Ask) -> TlsReports {
        let answer = ask(&format!("_smtp._tls.{domain}"), RecordType::Txt);
        if answer.failed() {
            return TlsReports::Unanswered;
        }
        let mut records = answer.texts();
        records.retain(|r| r.starts_with("v=TLSRPTv1"));
        let [record] = records[..] else {
            return if records.is_empty() {
                TlsReports::None
            } else {
                TlsReports::BadRecord
            };
        };
        let to: Vec<String> = tag(&tags(record), "rua")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|t| {
                let t = t.to_lowercase();
                t.starts_with("mailto:") || t.starts_with("https:")
            })
            .map(str::to_string)
            .collect();
        if to.is_empty() {
            TlsReports::BadRecord
        } else {
            TlsReports::Found { to }
        }
    }
}
