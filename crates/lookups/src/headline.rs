use crate::{
    Checks, Time, bimi,
    certificate::{self, Fault},
    day::days_left,
    dmarc::{self, Policy},
    mail::{Reach, Route},
    policy::{self, Mode},
    registration::{self, OwnerReading},
    resolvers::{Dnssec, NameServer, RegistryMismatch},
    sending,
    spf::{self, Spf},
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

/// What the Email lookups found.
pub struct Email<'a> {
    pub domain: &'a str,
    pub route: &'a Route,
    /// `None` when its servers weren't tried.
    pub reach: Option<Reach>,
    pub sending: &'a sending::Reading,
    /// `None` when the lookup went unanswered.
    pub spf: Option<&'a Spf>,
    pub dmarc: &'a dmarc::Reading,
    pub policy: &'a policy::Reading,
    pub bimi: &'a bimi::Reading,
}

impl Email<'_> {
    pub fn headline(&self) -> Headline {
        use Level::*;
        let domain = self.domain;
        if *self.route == Route::Unanswered {
            let note = format!("The lookup for {domain} went unanswered");
            return says(Unknown, "Email couldn't be checked", note);
        }
        if self.reach == Some(Reach::None) {
            return if *self.route == Route::Itself {
                let note = format!("{domain} has no MX record, and nothing answers mail there");
                says(Warn, "No mail servers are listed", note)
            } else {
                let note = format!("Mail to {domain} is waiting or bouncing");
                says(Bad, "No mail server is answering", note)
            };
        }
        if let policy::Reading::Found(p) = self.policy
            && p.mode == Mode::Enforce
            && !p.missing.is_empty()
        {
            let note = format!("The MTA-STS policy leaves out {}", p.missing.join(", "));
            return says(Bad, "Some senders can't deliver", note);
        }
        (self.unsafe_sending())
            .or_else(|| self.forgery())
            .or_else(|| self.servers_down())
            .or_else(|| self.incomplete())
            .or_else(|| self.no_logo())
            .unwrap_or_else(|| self.working())
    }

    fn unsafe_sending(&self) -> Option<Headline> {
        let (title, server, note) = match self.sending {
            sending::Reading::BadCertificate { server } => {
                ("The sending server's certificate isn't trusted", server, "")
            }
            sending::Reading::NoTls { server } => (
                "The sending server doesn't encrypt",
                server,
                " doesn't offer TLS",
            ),
            _ => return None,
        };
        let note = format!("{} on port {}{note}", server.host, server.port);
        Some(says(Level::Warn, title, note))
    }

    fn forgery(&self) -> Option<Headline> {
        if let Some(broken) = self
            .spf
            .and_then(|s| s.problems.iter().find(|p| p.is_fatal()))
        {
            return Some(says(
                Level::Warn,
                "SPF is broken",
                broken.explained(self.domain),
            ));
        }
        let note = match self.dmarc {
            dmarc::Reading::Missing => "There is no DMARC record".into(),
            dmarc::Reading::Several { at } => {
                format!("{at} has more than one DMARC record, so receivers use none")
            }
            dmarc::Reading::Found(d) if d.policy == Policy::None => {
                "DMARC is set to take no action".into()
            }
            _ => return None,
        };
        Some(says(Level::Warn, "The From address can be forged", note))
    }

    fn servers_down(&self) -> Option<Headline> {
        if let Some(Reach::Some { down }) = self.reach {
            let title = if down == 1 {
                "One mail server isn't answering".into()
            } else {
                format!("{down} mail servers aren't answering")
            };
            return Some(says(
                Level::Warn,
                title,
                "Others are, so mail still arrives",
            ));
        }
        let sending::Reading::Silent { server } = self.sending else {
            return None;
        };
        let note = format!("{} didn't answer on port {}", server.host, server.port);
        Some(says(
            Level::Warn,
            "The sending server isn't answering",
            note,
        ))
    }

    fn incomplete(&self) -> Option<Headline> {
        let spf = self.spf;
        if spf.is_some_and(|s| s.record.is_none()) {
            let note = format!(
                "Receivers can't tell which servers may send for {}",
                self.domain
            );
            return Some(says(Level::Warn, "There is no SPF record", note));
        }
        let problems = spf.map_or(&[][..], |s| &s.problems);
        if spf.is_none()
            || *self.dmarc == dmarc::Reading::Unanswered
            || (problems.iter()).any(|p| matches!(p, spf::Problem::Unanswered { .. }))
        {
            let note = "A lookup went unanswered. Pull down to try again.";
            return Some(says(Level::Unknown, "Some of it couldn't be read", note));
        }
        problems.iter().find_map(|p| match p {
            spf::Problem::Ignored { terms } => Some(says(
                Level::Warn,
                "Part of the SPF record is ignored",
                format!("Receivers skip {}", terms.join(" ")),
            )),
            _ => None,
        })
    }

    /// A logo is optional, so only one the domain asks for and won't get is worth a line.
    fn no_logo(&self) -> Option<Headline> {
        let note = match self.bimi {
            bimi::Reading::BadRecord => "The BIMI record isn't valid".into(),
            bimi::Reading::Several { at } => {
                format!("{at} has more than one BIMI record, so inboxes use none")
            }
            bimi::Reading::Found(b) => b.blocker.clone()?,
            _ => return None,
        };
        Some(says(Level::Warn, "The brand logo won't show", note))
    }

    fn working(&self) -> Headline {
        let domain = self.domain;
        if *self.route == Route::Refused {
            let note = format!("{domain} says so in its MX record");
            return says(Level::Fine, "Takes no email, on purpose", note);
        }
        if self.reach != Some(Reach::NetworkBlocks) {
            return says(Level::Fine, "Email is set up well", domain);
        }
        if let sending::Reading::Secure { .. } = self.sending {
            let note = "Receiving couldn't be tested: this network blocks port 25";
            return says(Level::Fine, "Email is set up well", note);
        }
        let note = "This network blocks port 25, so receiving wasn't tested";
        says(Level::Unknown, "The records are in order", note)
    }
}

pub(crate) fn count(n: i64, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}
