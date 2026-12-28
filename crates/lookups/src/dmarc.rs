use crate::{Ask, RecordType, host_name, tag, tags};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    None,
    Quarantine,
    Reject,
}

/// What a domain asks receivers to do with mail that fails SPF and DKIM (RFC 9989, which replaced
/// RFC 7489 in May 2026).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dmarc {
    #[serde(skip)]
    pub record: String,
    /// Where the record was found: the domain, or one above it.
    pub from: String,
    /// What applies to the domain asked about.
    pub policy: Policy,
    /// `t=y`: the domain asks receivers not to enforce the policy fully yet.
    pub testing: bool,
    /// Somebody gets the reports.
    pub reports: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum Reading {
    Found(Dmarc),
    Missing,
    /// Two records at one name are all discarded (section 4.10).
    Several {
        at: String,
    },
    Unanswered,
}

struct Found {
    name: String,
    record: String,
    psd: Option<String>,
}

pub fn read(domain: &str, ask: Ask) -> Reading {
    let domain = host_name(domain);
    let (mut found, mut several): (Vec<Found>, _) = (vec![], None);
    for name in tree_walk(&domain) {
        let answer = ask(&format!("_dmarc.{name}"), RecordType::Txt);
        // A record nearer the domain could be the one that failed to answer.
        if answer.failed() {
            return Reading::Unanswered;
        }
        let mut records = answer.texts();
        records.retain(|r| {
            let first = r.split(';').next().and_then(|t| t.split_once('='));
            first.is_some_and(|(n, v)| n.trim().eq_ignore_ascii_case("v") && v.trim() == "DMARC1")
        });
        match records[..] {
            [] => {}
            [record] if name == domain => {
                return Reading::Found(Dmarc::new(record, name, false));
            }
            [record] => {
                let psd = tag(&tags(record), "psd").map(str::to_lowercase);
                let last = matches!(psd.as_deref(), Some("y" | "n"));
                let record = record.to_string();
                found.push(Found { name, record, psd });
                if last {
                    break;
                }
            }
            _ => several = several.or(Some(name)),
        }
    }
    // The Organizational Domain's record, else its public suffix's (sections 4.10.1, 4.10.2).
    let Some(mut chosen) = found.pop() else {
        return several.map_or(Reading::Missing, |at| Reading::Several { at });
    };
    let labels = |f: &Found| f.name.split('.').count();
    if chosen.psd.as_deref() == Some("y")
        && let Some(below) = found.pop_if(|b| labels(b) == labels(&chosen) + 1)
    {
        chosen = below;
    }
    Reading::Found(Dmarc::new(&chosen.record, chosen.name, true))
}

/// The names asked, longest first: at most eight (section 4.10).
pub fn tree_walk(domain: &str) -> Vec<String> {
    let labels: Vec<&str> = domain.split('.').filter(|l| !l.is_empty()).collect();
    let skip = labels.len().saturating_sub(7).max(1);
    let above = (skip..labels.len()).map(|i| labels[i..].join("."));
    std::iter::once(domain.to_string()).chain(above).collect()
}

impl Dmarc {
    fn new(record: &str, from: String, inherited: bool) -> Dmarc {
        let tags = tags(record);
        let policy = |name| match tag(&tags, name)?.to_lowercase().as_str() {
            "none" => Some(Policy::None),
            "quarantine" => Some(Policy::Quarantine),
            "reject" => Some(Policy::Reject),
            _ => None,
        };
        Dmarc {
            // Without a valid `p` it counts as `none` (section 4.7).
            policy: (inherited.then(|| policy("sp")).flatten())
                .or_else(|| policy("p"))
                .unwrap_or(Policy::None),
            testing: tag(&tags, "t").is_some_and(|t| t.eq_ignore_ascii_case("y")),
            reports: tags.iter().any(|(n, v)| n == "rua" && !v.is_empty()),
            record: record.into(),
            from,
        }
    }
}
