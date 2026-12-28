//! Who is behind a domain, told from the names and headers their services leave. No registry says
//! which company hosts a site, so each finding carries what it was told from.

use crate::host_name;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::LazyLock};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Party {
    pub name: String,
    /// What says so: a server's name, or a header.
    pub evidence: String,
    /// False where it is only likely.
    pub sure: bool,
}

impl Party {
    fn new(name: &str, evidence: &str) -> Party {
        Party {
            name: name.into(),
            evidence: evidence.into(),
            sure: true,
        }
    }

    fn likely(name: &str, evidence: &str) -> Party {
        Party {
            sure: false,
            ..Party::new(name, evidence)
        }
    }
}

/// The spec's `lookups/providers.json`. In each list the first match wins.
#[derive(Deserialize)]
struct Table {
    web_front: Web,
    web_host: Web,
    dns_host: Vec<Known>,
    mail_filter: Vec<Known>,
    mail_boxes: Vec<Known>,
    mail_senders: Vec<Known>,
    verified: Vec<Starts>,
}

#[derive(Deserialize)]
struct Web {
    headers: Vec<Mark>,
    names: Vec<Known>,
    owners: Vec<Starts>,
}

/// A part of a header's value, in lower case; empty is any.
#[derive(Deserialize)]
struct Mark {
    header: String,
    value: String,
    name: String,
}

/// A company, and the names that give it away: `.example.com` for anything under it, `*x` for
/// anything containing `x`, else that name alone.
#[derive(Deserialize)]
struct Known {
    name: String,
    names: Vec<String>,
}

/// How a registry's or a TXT record of the company's begins, in lower case.
#[derive(Deserialize)]
struct Starts {
    name: String,
    starts: Vec<String>,
}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/lookups/providers.json"
    )))
    .expect("spec/lookups/providers.json")
});

impl Known {
    fn matches(&self, host: &str) -> bool {
        self.names.iter().any(|m| {
            if m.starts_with('.') {
                host.ends_with(m)
            } else if let Some(part) = m.strip_prefix('*') {
                host.contains(part)
            } else {
                host == m
            }
        })
    }
}

fn find<'a>(host: &str, known: impl IntoIterator<Item = &'a Known>) -> Option<&'a str> {
    let host = host_name(host);
    let found = known.into_iter().find(|k| k.matches(&host))?;
    Some(&found.name)
}

/// Who answers for the website.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WebHost {
    /// A network that passes visitors on to the server, and so hides where that is.
    pub front: Option<Party>,
    /// `None` when only the front shows.
    pub host: Option<Party>,
}

impl WebHost {
    /// `chain`: the aliases followed from the name, itself first. `headers`: of the server's
    /// reply, their names in lower case. `owner`: the organization its address belongs to, or
    /// the network where the registry names none.
    pub fn new(chain: &[String], headers: &HashMap<String, String>, owner: Option<&str>) -> Self {
        let by_header = |web: &Web| {
            let mark = web.headers.iter().find(|m| {
                let value = headers.get(&m.header);
                value.is_some_and(|v| v.to_lowercase().contains(&m.value))
            })?;
            Some(Party::new(
                &mark.name,
                &format!("Its {} header", mark.header),
            ))
        };
        // An alias's last name is nearest the server.
        let by_alias = |web: &Web| {
            let mut aliases = chain.iter().skip(1).rev();
            aliases.find_map(|a| Some(Party::new(find(a, &web.names)?, a)))
        };
        let table = &*TABLE;
        let mut front = by_header(&table.web_front).or_else(|| by_alias(&table.web_front));
        let mut host = by_header(&table.web_host).or_else(|| by_alias(&table.web_host));
        if let Some(name) = owner {
            if let Some(known) = owned(name, &table.web_front.owners) {
                front = front.or_else(|| Some(Party::new(known, "Its address")));
            } else if front.is_none() && host.is_none() {
                let name = owned(name, &table.web_host.owners).unwrap_or(name);
                host = Some(Party::likely(name, "It runs the network the site is on"));
            }
        }
        // Cloudflare Pages behind Cloudflare is one company, not one hiding another.
        if let (Some(f), Some(h)) = (&front, &host)
            && h.name.starts_with(&f.name)
        {
            front = None;
        }
        WebHost { front, host }
    }
}

fn owned<'a>(name: &str, known: &'a [Starts]) -> Option<&'a str> {
    let name = name.to_lowercase();
    let name = name.trim_start_matches('"');
    let found = |s: &&Starts| s.starts.iter().any(|start| name.starts_with(start));
    Some(&known.iter().find(found)?.name)
}

/// Who answers for the domain's DNS: one for each company, since a careful domain uses two.
pub fn dns_host(servers: &[String], zone: &str) -> Vec<Party> {
    parties(servers, zone, &TABLE.dns_host, "its own name servers")
}

/// Who answers for the domain's mail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MailHost {
    /// A service that checks incoming mail and hands it on.
    pub filter: Option<Party>,
    /// Who holds the mailboxes; `None` when only the filter shows.
    pub boxes: Option<Party>,
    /// Services the SPF record lets send for the domain.
    pub senders: Vec<String>,
}

impl MailHost {
    /// `autodiscover`: where that name of the domain leads, which is how Outlook finds its
    /// server.
    pub fn new(
        servers: &[String],
        zone: &str,
        spf: Option<&str>,
        autodiscover: Option<&str>,
    ) -> MailHost {
        let table = &*TABLE;
        let spf = spf.unwrap_or_default().to_lowercase();
        let includes: Vec<&str> = spf
            .split(' ')
            .map(|t| t.strip_prefix(['+', '?', '~', '-']).unwrap_or(t))
            .filter_map(|t| {
                t.strip_prefix("include:")
                    .or_else(|| t.strip_prefix("redirect="))
            })
            .collect();
        let known = table.mail_filter.iter().chain(&table.mail_boxes);
        let found = parties(servers, zone, known, "its own mail server");
        let is_filter = |p: &&Party| table.mail_filter.iter().any(|f| f.name == p.name);
        let filter = found.iter().find(is_filter).cloned();
        let shown = found.iter().find(|p| !is_filter(p)).cloned();
        let boxes = match (shown, &filter, autodiscover) {
            (Some(p), None, _) => Some(p),
            // Beside a filter, another MX is as likely a spare as the mailboxes.
            (Some(p), Some(_), _) => Some(Party { sure: false, ..p }),
            (None, None, _) => None,
            (None, _, Some(a)) if a.ends_with(".outlook.com") => {
                Some(Party::new("Microsoft 365", a))
            }
            (None, ..) => {
                let hints = [
                    ("Microsoft 365", "spf.protection.outlook.com"),
                    ("Google Workspace", "_spf.google.com"),
                ];
                let mut hints = hints.iter().filter(|(_, name)| includes.contains(name));
                // Two may both send; that doesn't say which one receives.
                match (hints.next(), hints.next()) {
                    (Some((name, include)), None) => {
                        Some(Party::likely(name, &format!("{include} in its SPF record")))
                    }
                    _ => None,
                }
            }
        };
        let mut senders: Vec<String> = vec![];
        for include in includes {
            let Some(name) = sender(include) else {
                continue;
            };
            let shown = [&filter, &boxes].into_iter().flatten();
            if !shown.into_iter().any(|p| p.name == name) && !senders.iter().any(|s| s == name) {
                senders.push(name.into());
            }
        }
        MailHost {
            filter,
            boxes,
            senders,
        }
    }
}

/// The service whose SPF record has this name.
pub fn sender(name: &str) -> Option<&'static str> {
    find(name, &TABLE.mail_senders)
}

/// Who runs each server, once each, in the servers' order. An unknown company goes by its domain.
fn parties<'a>(
    servers: &[String],
    zone: &str,
    known: impl IntoIterator<Item = &'a Known> + Clone,
    own: &str,
) -> Vec<Party> {
    let zone = host_name(zone);
    let mut out: Vec<Party> = vec![];
    for server in servers.iter().map(|s| host_name(s)) {
        let party = if let Some(name) = find(&server, known.clone()) {
            Party::new(name, &server)
        } else if server == zone || server.ends_with(&format!(".{zone}")) {
            // The name is the domain's; the machine could be rented.
            Party::likely(own, &server)
        } else {
            Party::new(&owning_domain(&server), &server)
        };
        if !out.iter().any(|p| p.name == party.name) {
            out.push(party);
        }
    }
    out
}

/// The registered part of a server's name, near enough to show: `co.uk` and its like count as one
/// ending.
pub(crate) fn owning_domain(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    let long = matches!(
        labels[..],
        [.., _, "co" | "com" | "net" | "org" | "ac" | "gov", last] if last.len() == 2
    );
    let keep = if long { 3 } else { 2 };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

/// The services that a domain's TXT records name. A service that wants proof of control has the
/// owner publish a token of its own, and few take it down later: it says someone once set the
/// service up, not that it is in use. Each once, the most common first, since name servers
/// shuffle their records.
pub fn verified(texts: &[String]) -> Vec<&'static str> {
    let texts: Vec<String> = texts
        .iter()
        // Marks are shorter than this; a record can be 64 KB.
        .map(|t| t.trim_start().chars().take(48).collect::<String>())
        .map(|t| t.to_lowercase())
        .collect();
    TABLE
        .verified
        .iter()
        .filter(|s| {
            let mut marks = s.starts.iter();
            marks.any(|m| texts.iter().any(|t| t.starts_with(m)))
        })
        .map(|s| s.name.as_str())
        .collect()
}
