//! What a domain's own name servers say, beside its registration and the public resolvers.

use crate::{Checks, Exchange, Question, Record, RecordType, Reply, Value, host_name};
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

/// What one of a domain's name servers said when asked directly for the zone's SOA record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NameServer {
    Answered,
    /// It answers, but doesn't speak for this domain.
    WrongReply,
    Silent,
}

impl NameServer {
    /// Of a reply to an SOA question about `zone`.
    pub fn read(reply: Option<&Reply>, zone: &str) -> NameServer {
        let Some(reply) = reply else {
            return NameServer::Silent;
        };
        let speaks = reply.authoritative
            && reply.code == 0
            && (reply.answers.iter())
                .any(|r| r.name == host_name(zone) && r.kind == RecordType::Soa);
        if speaks {
            NameServer::Answered
        } else {
            NameServer::WrongReply
        }
    }
}

/// Where a domain's registration and its own NS records name different servers. It is the one
/// thing about name servers worth a warning: one that is silent may only be out of this network's
/// reach, and the others cover for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegistryMismatch {
    pub only_registry: Vec<String>,
    pub only_domain: Vec<String>,
}

impl RegistryMismatch {
    /// `None` where they agree, or where either side is unknown.
    pub fn find(registry: &[String], domain: &[String]) -> Option<RegistryMismatch> {
        let set =
            |names: &[String]| -> BTreeSet<String> { names.iter().map(|n| host_name(n)).collect() };
        let (a, b) = (set(registry), set(domain));
        (!a.is_empty() && !b.is_empty() && a != b).then(|| RegistryMismatch {
            only_registry: a.difference(&b).cloned().collect(),
            only_domain: b.difference(&a).cloned().collect(),
        })
    }
}

/// How a name leads to addresses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Forward {
    /// The aliases followed, the name asked first; one entry when it isn't an alias.
    pub chain: Vec<String>,
    pub addresses: Vec<String>,
    /// Seconds until the first of these records has to be asked for again.
    pub ttl: Option<u32>,
}

impl Forward {
    pub fn new(name: &str, records: &[Record]) -> Forward {
        let mut chain = vec![host_name(name)];
        while chain.len() < Checks::get().limits.alias_chain {
            let last = chain.last().unwrap();
            let next = records.iter().find_map(|r| match &r.value {
                Value::Host(h) if r.kind == RecordType::Cname && r.name == *last => Some(h),
                _ => None,
            });
            match next {
                Some(n) if !chain.contains(n) => chain.push(n.clone()),
                _ => break,
            }
        }
        let mut addresses: Vec<String> = vec![];
        for r in records {
            if let Value::Address(a) = &r.value
                && !addresses.contains(a)
            {
                addresses.push(a.clone());
            }
        }
        Forward {
            chain,
            addresses,
            ttl: records.iter().map(|r| r.ttl).min(),
        }
    }
}

/// Whether a public resolver gives what a domain's own name servers do. After a change it won't
/// until its copy expires. Some domains answer each place differently on purpose, so a difference
/// isn't a fault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Spread {
    pub resolver: String,
    #[serde(flatten)]
    pub outcome: SpreadOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum SpreadOutcome {
    Same,
    /// `Same` but for A or AAAA sets that are each a few addresses of one large pool.
    Pool,
    Different {
        differences: Vec<Difference>,
    },
    Unanswered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Difference {
    #[serde(rename = "type")]
    pub kind: RecordType,
    pub resolver: Vec<String>,
    pub servers: Vec<String>,
    /// Seconds the resolver may keep its copy; `None` when it has none.
    pub ttl: Option<u32>,
}

impl Spread {
    /// `None` when none of `servers`, the zone's own, answers.
    pub fn read(name: &str, servers: &[String], exchange: Exchange) -> Option<Vec<Spread>> {
        let kinds = [
            RecordType::A,
            RecordType::Aaaa,
            RecordType::Mx,
            RecordType::Txt,
        ];
        let truth: Vec<(RecordType, Reply)> = kinds
            .into_iter()
            .filter_map(|kind| {
                let own = |server: &str| {
                    exchange(server, &Question::new(name, kind))
                        .filter(|r| r.authoritative && r.is_answer())
                };
                Some((kind, servers.iter().take(2).find_map(|s| own(s))?))
            })
            .collect();
        if truth.is_empty() {
            return None;
        }
        let ask = |address: &str| {
            let mut differences: Vec<Difference> = vec![];
            let (mut heard, mut pool) = (false, false);
            for (kind, own) in &truth {
                let reply = exchange(address, &Question::recursive(name, *kind));
                let Some(reply) = reply.filter(Reply::is_answer) else {
                    continue;
                };
                heard = true;
                let Some(d) = difference(name, *kind, own, &reply) else {
                    continue;
                };
                // An alias is answered with for every type, so it would be told of four times.
                let told = |t: &Difference| t.resolver == d.resolver && t.servers == d.servers;
                if d.is_pool() {
                    pool = true;
                } else if !differences.iter().any(told) {
                    differences.push(d);
                }
            }
            match (heard, differences.is_empty(), pool) {
                (false, ..) => SpreadOutcome::Unanswered,
                (true, false, _) => SpreadOutcome::Different { differences },
                (true, true, true) => SpreadOutcome::Pool,
                (true, true, false) => SpreadOutcome::Same,
            }
        };
        let spread = Checks::get().resolvers.iter().map(|r| Spread {
            resolver: r.name.clone(),
            outcome: ask(&r.address),
        });
        Some(spread.collect())
    }
}

impl Difference {
    /// A large network gives each question a few of a site's addresses, all in the same networks:
    /// a /24 or a /48, about the smallest the internet routes.
    fn is_pool(&self) -> bool {
        let networks = |addresses: &[String]| -> Option<HashSet<Vec<u8>>> {
            let network = |a: &String| match a.parse().ok()? {
                IpAddr::V4(a) => Some(a.octets()[..3].to_vec()),
                IpAddr::V6(a) => Some(a.octets()[..6].to_vec()),
            };
            addresses.iter().map(network).collect()
        };
        matches!(self.kind, RecordType::A | RecordType::Aaaa)
            && self.resolver.len() > 1
            && self.servers.len() > 1
            && networks(&self.resolver).is_some_and(|n| Some(n) == networks(&self.servers))
    }
}

/// Only of records at the name itself: where an alias leads is another zone's to say.
fn difference(
    name: &str,
    kind: RecordType,
    servers: &Reply,
    resolver: &Reply,
) -> Option<Difference> {
    let name = host_name(name);
    let own = |reply: &'_ Reply| -> Vec<Record> {
        let own = reply.answers.iter().filter(|r| r.name == name);
        own.cloned().collect()
    };
    let (ours, theirs) = (own(servers), own(resolver));
    let values = |records: &[Record]| -> HashSet<Value> {
        records.iter().map(|r| r.value.clone()).collect()
    };
    if values(&ours) == values(&theirs) {
        return None;
    }
    let shown = |records: &[Record]| {
        let mut v: Vec<String> = records.iter().map(|r| r.value.shown()).collect();
        v.sort();
        v
    };
    Some(Difference {
        kind,
        resolver: shown(&theirs),
        servers: shown(&ours),
        ttl: theirs.iter().map(|r| r.ttl).min(),
    })
}

/// Whether a domain's answers are signed, and whether the signatures hold, as judged by a
/// resolver that checks them (RFC 4035).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Dnssec {
    Signed,
    Unsigned,
    /// It has keys, but the zone above doesn't vouch for them, so nobody checks.
    Incomplete,
    /// Resolvers that check refuse to answer for it.
    Broken,
    Unanswered,
}

impl Dnssec {
    pub fn read(zone: &str, exchange: Exchange) -> Dnssec {
        const SERVER_FAILURE: u8 = 2;
        for resolver in &Checks::get().resolvers {
            let ask = |question: Question| exchange(&resolver.address, &question);
            let Some(reply) = ask(Question::recursive(zone, RecordType::Soa)) else {
                continue;
            };
            if reply.code == SERVER_FAILURE {
                // It answers once told not to check, so the check is what failed.
                let unchecked = ask(Question {
                    unchecked: true,
                    ..Question::recursive(zone, RecordType::Soa)
                });
                if unchecked.is_some_and(|r| r.code == 0) {
                    return Dnssec::Broken;
                }
                continue;
            }
            if reply.code != 0 {
                continue;
            }
            if reply.authentic {
                return Dnssec::Signed;
            }
            let keys = ask(Question::recursive(zone, RecordType::Dnskey));
            let has_keys =
                |r: Reply| r.code == 0 && r.answers.iter().any(|r| r.kind == RecordType::Dnskey);
            return if keys.is_some_and(has_keys) {
                Dnssec::Incomplete
            } else {
                Dnssec::Unsigned
            };
        }
        Dnssec::Unanswered
    }
}
