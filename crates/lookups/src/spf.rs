use crate::{
    Ask, RecordType, host_name,
    term::{Sign, Term},
};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use std::collections::{BTreeSet, HashSet};

/// Which servers may send mail as a domain (RFC 7208).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Spf {
    pub record: Option<String>,
    /// The domains it includes, in order, at the top level only: these are the services in use.
    pub includes: Vec<String>,
    /// Terms that make the receiver ask DNS, its includes' own counted.
    pub lookups: usize,
    /// What becomes of every other sender; `None` when the record doesn't say, which means
    /// neutral.
    pub rest: Option<Sign>,
    pub problems: Vec<Problem>,
    /// Names it looks up that lead nowhere.
    pub voids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Problem {
    /// Receivers then treat the domain as having a broken record (section 4.5).
    SeveralRecords,
    /// A term outside the grammar voids the whole record (section 4.6). `domain` is whose record.
    Syntax {
        term: String,
        domain: String,
    },
    /// Section 4.6.4: past ten, receivers stop and return an error.
    TooManyLookups,
    /// Section 4.6.4: so do more than two that find nothing.
    TooManyVoidLookups {
        names: Vec<String>,
    },
    /// Section 4.6.4: so does an `mx` term that leads to more than ten servers.
    TooManyMailServers {
        name: String,
    },
    BrokenInclude {
        name: String,
    },
    Unanswered {
        name: String,
    },
    /// Section 5.5: "SHOULD NOT be published".
    UsesPtr,
    /// Section 5.1: ignored, so a server listed there isn't allowed. A redirect beside `all` is
    /// ignored wherever it stands (section 6.1).
    Ignored {
        terms: Vec<String>,
    },
    RepeatedInclude {
        name: String,
    },
    /// The SPF record type, which section 3.1 retired.
    OldType,
}

impl Problem {
    /// Receivers get an error instead of an answer, so the record protects nothing.
    pub fn is_fatal(&self) -> bool {
        use Problem::*;
        match self {
            SeveralRecords
            | Syntax { .. }
            | TooManyLookups
            | TooManyVoidLookups { .. }
            | TooManyMailServers { .. }
            | BrokenInclude { .. } => true,
            Unanswered { .. } | UsesPtr | Ignored { .. } | RepeatedInclude { .. } | OldType => {
                false
            }
        }
    }
}

impl Problem {
    /// In plain words, for the headline and for the record's own list. `domain` is the one looked
    /// up.
    pub fn explained(&self, domain: &str) -> String {
        use Problem::*;
        match self {
            SeveralRecords => {
                format!("{domain} has more than one SPF record, so receivers use none")
            }
            Syntax { term, domain: at } => {
                let whose = if *at == host_name(domain) {
                    "the record".into()
                } else {
                    format!("{at}'s record")
                };
                format!("{term} in {whose} isn't valid, so receivers reject all of it")
            }
            TooManyLookups => {
                format!("It needs more than {LOOKUP_LIMIT} DNS lookups, where receivers stop")
            }
            TooManyVoidLookups { names } => {
                let names: Vec<&str> = BTreeSet::from_iter(names.iter().map(String::as_str))
                    .into_iter()
                    .collect();
                format!(
                    "{} lead nowhere, and receivers allow only {VOID_LIMIT} such lookups",
                    names.join(", ")
                )
            }
            TooManyMailServers { name } => format!(
                "{name} has more than {MAIL_SERVER_LIMIT} mail servers, where receivers stop"
            ),
            BrokenInclude { name } => {
                format!("It includes {name}, which has no usable SPF record")
            }
            Unanswered { name } => format!("The lookup for {name} went unanswered"),
            UsesPtr => "It uses ptr, which the standard says not to: it is slow, and some \
                        receivers skip it"
                .into(),
            Ignored { terms } => format!(
                "Receivers skip {}, because the record has an all",
                terms.join(" ")
            ),
            RepeatedInclude { name } => {
                format!("{name} is included twice, which wastes a lookup")
            }
            OldType => {
                "There is also a record of the old SPF type, which receivers no longer read".into()
            }
        }
    }
}

const LOOKUP_LIMIT: usize = 10;
const VOID_LIMIT: usize = 2;
pub(crate) const MAIL_SERVER_LIMIT: usize = 10;

impl Serialize for Spf {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut o = s.serialize_struct("Spf", 6)?;
        o.serialize_field("record", &self.record)?;
        o.serialize_field("includes", &self.includes)?;
        o.serialize_field("lookups", &self.lookups)?;
        o.serialize_field("problems", &self.problems)?;
        o.serialize_field("rest", &self.rest)?;
        o.serialize_field("broken", &self.is_broken())?;
        o.end()
    }
}

/// Who is asking, as a record is followed.
struct Walk<'a> {
    /// The names on the way here, to stop at a loop.
    seen: Vec<String>,
    /// Its `all` decides for the domain, as a redirect's does too.
    top: bool,
    /// The domain's owner wrote it.
    own: bool,
    ask: Ask<'a>,
}

impl Spf {
    /// `None` when the question itself went unanswered.
    pub fn read(domain: &str, ask: Ask) -> Option<Spf> {
        let mut spf = Spf::default();
        let answers = crate::each(&[RecordType::Txt, RecordType::Spf], |t| ask(domain, *t));
        let (answer, old) = (&answers[0], &answers[1]);
        if answer.failed() {
            return None;
        }
        let mut records = answer.texts();
        records.retain(|t| is_record(t));
        if records.len() > 1 {
            spf.problems.push(Problem::SeveralRecords);
        }
        if let Some(record) = records.first() {
            spf.record = Some(record.to_string());
            if records.len() == 1 {
                let domain = host_name(domain);
                let walk = Walk {
                    seen: vec![domain.clone()],
                    top: true,
                    own: true,
                    ask,
                };
                spf.walk(record, &domain, &walk);
            }
            if spf.voids.len() > VOID_LIMIT {
                let names = spf.voids.clone();
                spf.problems.push(Problem::TooManyVoidLookups { names });
            }
        }
        if old.records().iter().any(|r| r.kind == RecordType::Spf) {
            spf.problems.push(Problem::OldType);
        }
        Some(spf)
    }

    pub fn is_broken(&self) -> bool {
        self.problems.iter().any(Problem::is_fatal)
    }

    fn walk(&mut self, record: &str, domain: &str, w: &Walk) {
        let Some(terms) = self.parse(record, domain) else {
            return;
        };
        let all = terms.iter().position(|t| matches!(t.1, Term::All(_)));
        if w.own {
            self.advise(&terms, all);
        }
        // Said before the lookups, which may stop short of it.
        if let Some(Term::All(sign)) = all.map(|i| &terms[i].1)
            && (w.top || self.rest.is_none())
        {
            self.rest = Some(*sign);
        }
        for (_, term) in &terms {
            match term {
                // Nothing after it is ever read.
                Term::All(_) => return,
                // A redirect is read last, wherever it stands, and only where the record has no
                // `all` (section 6.1).
                Term::Ip(_) | Term::Explanation | Term::UnknownModifier | Term::Redirect(_) => {
                    continue;
                }
                _ if !self.count() => return,
                Term::Include(name) => {
                    if w.own {
                        self.includes.push(name.clone());
                    }
                    self.follow(name, false, w);
                }
                Term::A(name, _) => {
                    let name = name.as_deref().unwrap_or(domain);
                    self.look(name, &[RecordType::A, RecordType::Aaaa], w.ask);
                }
                Term::Exists(name) => {
                    self.look(name, &[RecordType::A], w.ask);
                }
                Term::Mx(name, _) => {
                    let name = name.as_deref().unwrap_or(domain);
                    if self.look(name, &[RecordType::Mx], w.ask) > MAIL_SERVER_LIMIT {
                        let name = name.to_string();
                        self.problems.push(Problem::TooManyMailServers { name });
                    }
                }
                Term::Ptr(_) => {}
            }
            if self.problems.contains(&Problem::TooManyLookups) {
                return;
            }
        }
        for (_, term) in &terms {
            if let Term::Redirect(name) = term {
                if !self.count() {
                    return;
                }
                self.follow(name, true, w);
            }
        }
    }

    fn parse(&mut self, record: &str, domain: &str) -> Option<Vec<(String, Term)>> {
        let mut terms: Vec<(String, Term)> = vec![];
        for text in words(record) {
            let same = |a: &Term, b: &Term| {
                std::mem::discriminant(a) == std::mem::discriminant(b)
                    && matches!(a, Term::Redirect(_) | Term::Explanation)
            };
            match Term::read(text) {
                // Each of these may appear once (section 6).
                Some(term) if !terms.iter().any(|t| same(&t.1, &term)) => {
                    terms.push((text.into(), term));
                }
                _ => {
                    self.problems.push(Problem::Syntax {
                        term: text.into(),
                        domain: domain.into(),
                    });
                    return None;
                }
            }
        }
        Some(terms)
    }

    /// What works, but not as its author may think.
    fn advise(&mut self, terms: &[(String, Term)], all: Option<usize>) {
        if terms.iter().any(|t| matches!(t.1, Term::Ptr(_))) {
            self.problems.push(Problem::UsesPtr);
        }
        if let Some(all) = all {
            let ignored: Vec<String> = terms
                .iter()
                .enumerate()
                .filter(|(i, t)| match t.1 {
                    Term::Redirect(_) => true,
                    Term::Explanation | Term::UnknownModifier => false,
                    _ => *i > all,
                })
                .map(|(_, t)| t.0.clone())
                .collect();
            if !ignored.is_empty() {
                self.problems.push(Problem::Ignored { terms: ignored });
            }
        }
        let (mut seen, mut told) = (HashSet::new(), HashSet::new());
        for (_, term) in terms {
            if let Term::Include(name) = term
                && !seen.insert(name)
                && told.insert(name)
            {
                let name = name.clone();
                self.problems.push(Problem::RepeatedInclude { name });
            }
        }
    }

    fn count(&mut self) -> bool {
        self.lookups += 1;
        if self.lookups > LOOKUP_LIMIT {
            self.problems.push(Problem::TooManyLookups);
        }
        self.lookups <= LOOKUP_LIMIT
    }

    /// Notes a name that leads nowhere, and returns how many records it has. A receiver asks for
    /// one IP version, the sender's, so a name with either kind of address counts as found.
    fn look(&mut self, name: &str, kinds: &[RecordType], ask: Ask) -> usize {
        // A macro stands for the sender's address, which only a receiver has.
        if name.contains('%') {
            return 0;
        }
        for kind in kinds {
            let answer = ask(name, *kind);
            if answer.failed() {
                let name = name.to_string();
                self.problems.push(Problem::Unanswered { name });
                return 0;
            }
            let found = answer.records().iter().filter(|r| r.kind == *kind).count();
            if found > 0 {
                return found;
            }
        }
        self.voids.push(name.into());
        0
    }

    fn follow(&mut self, name: &str, redirect: bool, w: &Walk) {
        if name.contains('%') {
            return;
        }
        let broken = Problem::BrokenInclude { name: name.into() };
        if w.seen.iter().any(|s| s == name) {
            return self.problems.push(broken);
        }
        let answer = (w.ask)(name, RecordType::Txt);
        if answer.failed() {
            let name = name.to_string();
            return self.problems.push(Problem::Unanswered { name });
        }
        let mut records = answer.texts();
        records.retain(|t| is_record(t));
        let [record] = records[..] else {
            return self.problems.push(broken);
        };
        // An include's own `all` decides nothing for the domain; a redirect's does.
        let mine = self.rest;
        let mut seen = w.seen.clone();
        seen.push(name.into());
        let next = Walk {
            seen,
            top: redirect,
            own: false,
            ask: w.ask,
        };
        self.walk(record, name, &next);
        if !redirect {
            self.rest = mine;
        }
    }
}

pub(crate) fn is_record(text: &str) -> bool {
    let text = text.to_lowercase();
    text == "v=spf1" || text.starts_with("v=spf1 ")
}

/// A record's terms. Only a space separates them.
pub(crate) fn words(record: &str) -> impl Iterator<Item = &str> {
    record.split(' ').filter(|w| !w.is_empty()).skip(1)
}
