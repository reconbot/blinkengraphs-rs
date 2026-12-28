//! Every server a domain's SPF record lets send, its includes followed to the addresses they
//! name. `Spf` stops where a receiver does; this goes on, to show what the owner meant to allow.

use crate::{
    Answer, Ask, Checks, RecordType, Value, each, host_name, listed,
    spf::{MAIL_SERVER_LIMIT, is_record, words},
    term::{Lengths, Sign, Term},
};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    /// Addresses or blocks; `host` where the record names a server instead.
    Addresses(Vec<String>, Option<String>),
    /// A term only a receiver can judge, as the record has it: it depends on the sender.
    Rule(String),
    Everyone,
    NoAddress(String),
    Unanswered(String),
    /// Past the limit on names.
    NotAsked(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sender {
    pub who: Who,
    /// False where the term, or the include that led to it, has a sign other than `+`.
    pub allowed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Read(Vec<Sender>),
    /// None, several, or one that breaks the grammar: receivers use none of it.
    Unusable,
    Unanswered,
    NotAsked,
}

/// One SPF record on the way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    /// The record that includes it; `None` for the domain's own.
    pub via: Option<String>,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Senders {
    /// The domain's own first, then what it includes, then what those do.
    pub sources: Vec<Source>,
    /// Some of it was left out, for size.
    pub is_cut: bool,
}

/// A term, before the servers it names are looked up.
enum Draft {
    Sender(Who),
    Host(String, Lengths, String),
    Mail(String, Lengths, String),
}

impl Senders {
    /// `record`: the domain's own, as `Spf::read` found it.
    pub fn read(domain: &str, record: &str, ask: Ask) -> Senders {
        let limits = &Checks::get().limits;
        let mut out = Senders::default();
        let domain = host_name(domain);
        let mut names = limits.spf_names;
        let mut seen = HashSet::from([domain.clone()]);
        let mut drafts: Vec<Vec<(Draft, bool)>> = vec![];
        let mut last: Option<Source> = None;
        let source = |name: String, via| Source {
            name,
            via,
            outcome: Outcome::Read(vec![]),
        };
        let mut level = vec![(source(domain, None), true)];
        let mut texts = vec![Some(vec![record.to_string()])];
        while !level.is_empty() {
            let mut next: Vec<(Source, bool)> = vec![];
            for ((mut here, allowed), texts) in level.into_iter().zip(texts) {
                let terms = texts.as_ref().and_then(|t| match &t[..] {
                    [record] => terms(record),
                    _ => None,
                });
                let mut found = vec![];
                match terms {
                    None if texts.is_none() => here.outcome = Outcome::Unanswered,
                    None => here.outcome = Outcome::Unusable,
                    Some(terms) => {
                        for (text, term) in terms {
                            let passes = allowed && Term::sign(&text) == Sign::Pass;
                            let own = |n: Option<String>| n.unwrap_or_else(|| here.name.clone());
                            let draft = match term {
                                Term::Include(n) | Term::Redirect(n) if n.contains('%') => {
                                    Draft::Sender(Who::Rule(text))
                                }
                                Term::Include(name) | Term::Redirect(name) => {
                                    if !seen.insert(name.clone()) {
                                        continue;
                                    }
                                    let via = Some(here.name.clone());
                                    if names == 0 {
                                        // The first of them says so for all.
                                        last.get_or_insert(Source {
                                            name,
                                            via,
                                            outcome: Outcome::NotAsked,
                                        });
                                        out.is_cut = true;
                                        continue;
                                    }
                                    names -= 1;
                                    next.push((source(name, via), passes));
                                    continue;
                                }
                                Term::Ip(a) => Draft::Sender(Who::Addresses(vec![a], None)),
                                Term::A(name, l) => Draft::Host(own(name), l, text),
                                Term::Mx(name, l) => Draft::Mail(own(name), l, text),
                                Term::Exists(_) | Term::Ptr(_) => Draft::Sender(Who::Rule(text)),
                                Term::All(Sign::Pass) => Draft::Sender(Who::Everyone),
                                Term::All(_) | Term::Explanation | Term::UnknownModifier => {
                                    continue;
                                }
                            };
                            found.push((draft, passes));
                        }
                    }
                }
                if found.len() > limits.spf_senders_per_record {
                    out.is_cut = true;
                    found.truncate(limits.spf_senders_per_record);
                }
                out.sources.push(here);
                drafts.push(found);
            }
            level = next;
            texts = each(&level, |(s, _)| {
                let answer = ask(&s.name, RecordType::Txt);
                let records = answer.texts().into_iter().filter(|t| is_record(t));
                (!answer.failed()).then(|| records.map(str::to_string).collect())
            });
        }
        out.resolve(drafts, names, ask);
        out.sources.extend(last);
        out
    }

    fn resolve(&mut self, drafts: Vec<Vec<(Draft, bool)>>, mut names: usize, ask: Ask) {
        let most = Checks::get().limits.spf_addresses_per_host;
        let mut cut = self.is_cut;
        // As many as the limit leaves room for, once each. A macro stands for the sender, which
        // only a receiver has.
        let mut take = |wanted: Vec<String>| {
            let mut seen = HashSet::new();
            let mut taken: Vec<String> = wanted
                .into_iter()
                .filter(|n| !n.contains('%') && seen.insert(n.clone()))
                .collect();
            if taken.len() > names {
                cut = true;
                taken.truncate(names);
            }
            names -= taken.len();
            taken
        };
        let all = || drafts.iter().flatten().map(|(d, _)| d);
        let wanted = all().filter_map(|d| match d {
            Draft::Mail(name, ..) => Some(name.clone()),
            _ => None,
        });
        let mail_names = take(wanted.collect());
        // The servers of each, or `None` where the question went unanswered.
        let found = each(&mail_names, |n| {
            let answer = ask(n, RecordType::Mx);
            let hosts = answer.records().iter().filter_map(|r| match &r.value {
                Value::Mail { host, .. } => Some(host_name(host)),
                _ => None,
            });
            (!answer.failed()).then(|| hosts.take(MAIL_SERVER_LIMIT).collect::<Vec<_>>())
        });
        let mail: HashMap<String, Option<Vec<String>>> =
            mail_names.into_iter().zip(found).collect();
        let servers = |name: &str| mail.get(name).cloned().flatten().unwrap_or_default();
        let wanted = all().flat_map(|d| match d {
            Draft::Host(name, ..) => vec![name.clone()],
            Draft::Mail(name, ..) => servers(name),
            Draft::Sender(_) => vec![],
        });
        let hosts = take(wanted.collect());
        let asked: Vec<(String, RecordType)> = hosts
            .iter()
            .flat_map(|h| [RecordType::A, RecordType::Aaaa].map(|t| (h.clone(), t)))
            .collect();
        let answers = each(&asked, |(host, t)| ask(host, *t));
        let addresses: HashMap<String, &[Answer]> =
            hosts.into_iter().zip(answers.chunks(2)).collect();
        let mut long = false;
        let mut who = |host: String, lengths: &Lengths| {
            let Some(answer) = addresses.get(&host) else {
                return Who::NotAsked(host);
            };
            let list = |answer: &Answer, kind, length: &Option<String>| -> Vec<String> {
                let own = answer.records().iter().filter(|r| r.kind == kind);
                own.filter_map(|r| match (&r.value, length) {
                    (Value::Address(a), Some(l)) => Some(format!("{a}/{l}")),
                    (Value::Address(a), None) => Some(a.clone()),
                    _ => None,
                })
                .collect()
            };
            let mut found = list(&answer[0], RecordType::A, &lengths.four);
            found.extend(list(&answer[1], RecordType::Aaaa, &lengths.six));
            if found.is_empty() {
                return if answer.iter().any(Answer::failed) {
                    Who::Unanswered(host)
                } else {
                    Who::NoAddress(host)
                };
            }
            long |= found.len() > most;
            found.truncate(most);
            Who::Addresses(found, Some(host))
        };
        for (source, drafts) in self.sources.iter_mut().zip(&drafts) {
            let Outcome::Read(senders) = &mut source.outcome else {
                continue;
            };
            for (draft, allowed) in drafts {
                let found = match draft {
                    Draft::Sender(w) => vec![w.clone()],
                    Draft::Host(name, _, text) | Draft::Mail(name, _, text)
                        if name.contains('%') =>
                    {
                        vec![Who::Rule(text.clone())]
                    }
                    Draft::Host(name, lengths, _) => vec![who(name.clone(), lengths)],
                    Draft::Mail(name, lengths, _) => match mail.get(name) {
                        None => vec![Who::NotAsked(name.clone())],
                        Some(None) => vec![Who::Unanswered(name.clone())],
                        Some(Some(s)) if s.is_empty() => vec![Who::NoAddress(name.clone())],
                        Some(Some(s)) => s.iter().map(|h| who(h.clone(), lengths)).collect(),
                    },
                };
                senders.extend(found.into_iter().map(|who| Sender {
                    who,
                    allowed: *allowed,
                }));
            }
        }
        self.is_cut = cut || long;
    }

    /// Every address and block that may send, once each.
    pub fn addresses(&self) -> Vec<&str> {
        let mut seen = HashSet::new();
        self.allowed()
            .filter_map(|w| match w {
                Who::Addresses(a, _) => Some(a),
                _ => None,
            })
            .flatten()
            .map(String::as_str)
            .filter(|a| seen.insert(*a))
            .collect()
    }

    pub fn lets_everyone_send(&self) -> bool {
        self.allowed().any(|w| *w == Who::Everyone)
    }

    fn allowed(&self) -> impl Iterator<Item = &Who> {
        self.sources
            .iter()
            .flat_map(|s| match &s.outcome {
                Outcome::Read(senders) => &senders[..],
                _ => &[],
            })
            .filter(|s| s.allowed)
            .map(|s| &s.who)
    }
}

/// The terms a receiver would reach, or `None` where one breaks the grammar.
fn terms(record: &str) -> Option<Vec<(String, Term)>> {
    let mut terms = words(record)
        .map(|t| Some((t.to_string(), Term::read(t)?)))
        .collect::<Option<Vec<_>>>()?;
    let leads = |t: &(String, Term)| matches!(t.1, Term::Redirect(_));
    if let Some(all) = terms.iter().position(|t| matches!(t.1, Term::All(_))) {
        terms.truncate(all + 1);
        terms.retain(|t| !leads(t));
    } else {
        // Read last, wherever it stands (section 6.1).
        terms.sort_by_key(leads);
    }
    Some(terms)
}

impl Source {
    /// What the record allows, as text: its addresses together on the first line, then a line for
    /// each server or rule.
    pub fn lines(&self) -> Vec<String> {
        let senders = match &self.outcome {
            Outcome::Unusable => return vec!["No usable SPF record".into()],
            Outcome::Unanswered => return vec!["The lookup went unanswered".into()],
            Outcome::NotAsked => {
                let most = Checks::get().limits.spf_names;
                return vec![format!(
                    "Not looked up, nor the rest: {most} names is this app's limit"
                )];
            }
            Outcome::Read(senders) => senders,
        };
        let (mut plain, mut refused, mut others) = (vec![], vec![], vec![]);
        for s in senders {
            let text = match &s.who {
                Who::Addresses(a, None) => {
                    let to = if s.allowed { &mut plain } else { &mut refused };
                    to.extend(a.iter().cloned());
                    continue;
                }
                Who::Addresses(a, Some(host)) => format!("{host}: {}", a.join(", ")),
                Who::Rule(rule) => format!("{rule} (depends on the sender)"),
                Who::Everyone => "Everyone".into(),
                Who::NoAddress(host) => format!("{host}: no address"),
                Who::Unanswered(host) => format!("{host}: no answer"),
                Who::NotAsked(host) => format!("{host}: not looked up"),
            };
            others.push(if s.allowed {
                text
            } else {
                format!("Not allowed: {text}")
            });
        }
        let mut lines = vec![];
        if !plain.is_empty() {
            lines.push(listed(&plain, 60));
        }
        if !refused.is_empty() {
            lines.push(format!("Not allowed: {}", listed(&refused, 60)));
        }
        lines.extend(others);
        if lines.is_empty() {
            lines.push("No servers of its own".into());
        }
        lines
    }
}

impl Serialize for Senders {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut o = s.serialize_struct("Senders", 4)?;
        o.serialize_field("addresses", &self.addresses())?;
        o.serialize_field("everyone", &self.lets_everyone_send())?;
        o.serialize_field("cut", &self.is_cut)?;
        o.serialize_field("sources", &self.sources)?;
        o.end()
    }
}

impl Serialize for Source {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut o = s.serialize_struct("Source", 3)?;
        o.serialize_field("name", &self.name)?;
        o.serialize_field("via", &self.via)?;
        o.serialize_field("lines", &self.lines())?;
        o.end()
    }
}
