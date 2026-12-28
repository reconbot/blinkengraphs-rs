use crate::{
    Checks, Time,
    certificate::{self, Fault},
    day::days_left,
    registration::{self, OwnerReading},
    resolvers::{Dnssec, NameServer, RegistryMismatch},
    tidy,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Fine,
    Unknown,
    Warn,
    Bad,
}

/// The one line a lookup opens with: the worst thing found, in plain words.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Headline {
    pub level: Level,
    pub title: String,
    pub note: String,
}

pub(crate) fn says(level: Level, title: impl Into<String>, note: impl Into<String>) -> Headline {
    Headline {
        level,
        title: title.into(),
        note: note.into(),
    }
}

/// What the Domain lookups found.
pub struct Domain<'a> {
    pub zone: &'a str,
    /// The name typed, which the certificate is for; `zone` is the domain it is in.
    pub host: &'a str,
    pub registration: &'a registration::Reading,
    /// Each name server, and what it said.
    pub servers: &'a [(String, NameServer)],
    pub certificate: &'a certificate::Reading,
    pub dnssec: Dnssec,
}

impl Domain<'_> {
    pub fn headline(&self, now: Time) -> Headline {
        use Level::*;
        let zone = self.zone;
        let registration = match self.registration {
            registration::Reading::Found(r) => Some(r),
            _ => None,
        };
        if let Some(expires) = registration.and_then(|r| r.expires) {
            let days = days_left(expires.time(), now);
            if days < 0 {
                let note = format!("{zone} ran out {} ago", count(-days, "day"));
                return says(Bad, "The registration has expired", note);
            }
            if days == 0 {
                return says(Warn, "The registration ends today", zone);
            }
            if days <= Checks::get().registration_ends_soon_days {
                let title = format!("The registration ends in {}", count(days, "day"));
                return says(Warn, title, zone);
            }
        }
        if self.dnssec == Dnssec::Broken {
            let note = format!("Its signatures don't hold, so many networks can't find {zone}");
            return says(Bad, "DNSSEC is broken", note);
        }
        if let Some(h) = self.certificate_fault(now) {
            return h;
        }
        let names: Vec<String> = self.servers.iter().map(|(n, _)| n.clone()).collect();
        let listed = registration.map_or(&[][..], |r| &r.name_servers);
        if RegistryMismatch::find(listed, &names).is_some() {
            return says(
                Warn,
                "The registry lists other name servers",
                format!("{zone}'s registration and its NS records don't match"),
            );
        }
        let answered = |(_, s): &&(String, NameServer)| *s == NameServer::Answered;
        let up = self.servers.iter().filter(answered).count();
        let note = match names.len() {
            0 => zone.to_string(),
            n => format!("{up} of {} answered", count(n as i64, "name server")),
        };
        says(Fine, "The domain is working", note)
    }

    /// `None` when there is nothing to warn of.
    fn certificate_fault(&self, now: Time) -> Option<Headline> {
        let certificate::Reading::Found(c) = self.certificate else {
            return None;
        };
        let host = self.host;
        let days = days_left(c.expires, now);
        let warns = format!("Browsers warn before they open {host}");
        Some(match c.fault(now) {
            Some(Fault::Expired) => says(
                Level::Bad,
                "The web certificate has expired",
                format!(
                    "It ran out {} ago, so browsers refuse {host}",
                    count((-days).max(1), "day")
                ),
            ),
            Some(Fault::NotYetValid) => says(
                Level::Bad,
                "The web certificate isn't valid yet",
                format!("Browsers refuse {host} until it is"),
            ),
            Some(Fault::Untrusted) => says(Level::Bad, "The web certificate isn't trusted", warns),
            Some(Fault::WrongName) => {
                says(Level::Bad, "The web certificate is for another name", warns)
            }
            None if c.ends_soon(now) => says(
                Level::Warn,
                if days <= 1 {
                    "The web certificate ends within a day".into()
                } else {
                    format!("The web certificate ends in {}", count(days, "day"))
                },
                format!("{host}'s renewal looks overdue"),
            ),
            None => return None,
        })
    }
}

/// Of an address: what a registry and its web server say of it.
pub fn address(
    address: &str,
    owner: &OwnerReading,
    certificate: &certificate::Reading,
    now: Time,
) -> Headline {
    // A certificate for names, not this address, is how shared servers work, so it isn't a fault
    // here.
    if let certificate::Reading::Found(c) = certificate
        && c.fault(now) == Some(Fault::Expired)
    {
        return says(
            Level::Warn,
            "Its web certificate has expired",
            tidy(&c.subject),
        );
    }
    match owner {
        OwnerReading::Found(o) => says(Level::Fine, format!("Run by {}", o.name), address),
        OwnerReading::Unlisted => says(Level::Unknown, "No registry lists this address", address),
        OwnerReading::Unanswered => says(Level::Unknown, "The registry didn't answer", address),
    }
}

pub(crate) fn count(n: i64, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}
