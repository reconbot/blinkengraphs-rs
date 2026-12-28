//! `email`: whether a domain's email works (spec `rules/email.md`).

use crate::{
    mode::{self, Outcome, at_once, unanswered},
    page::Page,
};
use lookups::{
    Checks, Time, Zone, bimi, companies, dkim, dmarc, each,
    headline::{self, Headline, Level},
    listed,
    mail::{Reach, Route, Server, ServerReading},
    mark, policy,
    senders::Senders,
    sending,
    spf::{Problem, Spf},
    term::Sign,
};
use serde_json::{Map, Value as Json, json};
use std::hash::{BuildHasher, RandomState};
use target::Chosen;
use wire::{dns, mail, web};

/// How many of a list a line names.
const LISTED: usize = 12;

/// What was found; a part not looked up is `None`.
#[derive(Default)]
pub struct Email {
    pub domain: String,
    pub route: Option<Route>,
    pub receiving: Vec<(Server, ServerReading)>,
    /// `None` where there was no server to try.
    pub reach: Option<Reach>,
    pub sending: Option<sending::Reading>,
    /// `None` inside when the question went unanswered.
    pub spf: Option<Option<Spf>>,
    pub senders: Option<Senders>,
    pub dmarc: Option<dmarc::Reading>,
    /// `None` inside when nothing was answered.
    pub keys: Option<Option<Vec<dkim::Key>>>,
    /// The selector a person named, where no key was under it.
    pub missed: Option<String>,
    pub policy: Option<policy::Reading>,
    pub reports: Option<policy::TlsReports>,
    pub bimi: Option<bimi::Reading>,
}

/// A selector nobody has.
fn nonsense() -> String {
    let random = RandomState::new().hash_one(0u8);
    (0..12)
        .map(|i| char::from(b'a' + (random >> (i * 5)) as u8 % 26))
        .collect()
}

/// Port 25 of each; a network that blocks it is told apart by a server known to be up.
fn receive(servers: Vec<Server>) -> (Vec<(Server, ServerReading)>, Option<Reach>) {
    let readings = each(&servers, |s| mail::receiving(&s.host));
    let reach = (!servers.is_empty()).then(|| match Reach::judge(&readings, false) {
        Reach::NetworkBlocks => Reach::judge(&readings, mail::port_25_open()),
        reach => reach,
    });
    (servers.into_iter().zip(readings).collect(), reach)
}

impl Email {
    pub fn look_up(host: &str, selector: Option<&str>) -> Email {
        let ask = &dns::ask;
        // `www.example.com` takes no mail itself; its domain does.
        let (mut domain, mut route) = (host.to_string(), Route::read(host, ask));
        if route == Route::Itself
            && let Zone::Zone { zone } = Zone::find(host, ask)
            && zone != host
        {
            route = Route::read(&zone, ask);
            domain = zone;
        }
        let name = domain.as_str();
        let servers = match &route {
            Route::Servers { servers } => servers.clone(),
            Route::Itself => vec![Server {
                host: domain.clone(),
                preference: 0,
            }],
            _ => vec![],
        };
        let hosts: Vec<String> = match &route {
            Route::Servers { servers } => servers.iter().map(|s| s.host.clone()).collect(),
            _ => vec![domain.clone()],
        };
        let mut e = Email::default();
        std::thread::scope(|s| {
            let receiving = s.spawn(|| receive(servers));
            let sending = s.spawn(|| match route {
                Route::Refused => sending::Reading::None,
                _ => {
                    let candidates = sending::candidates(name, &route, ask);
                    sending::Reading::first_of(&candidates, mail::sending)
                }
            });
            let spf = s.spawn(|| {
                let spf = Spf::read(name, ask);
                let record = spf.as_ref().and_then(|s| s.record.as_deref());
                let senders = record.map(|r| Senders::read(name, r, ask));
                (spf, senders)
            });
            let dmarc = s.spawn(|| {
                let dmarc = dmarc::read(name, ask);
                // Whether inboxes show a logo depends on DMARC.
                let now = model::now() as Time;
                let bimi = bimi::read(name, &dmarc, now, ask, &wire::bimi::System);
                (dmarc, bimi)
            });
            let keys = s.spawn(|| {
                let mut selectors = Checks::get().dkim_selectors.clone();
                if let Some(own) = selector.filter(|s| !selectors.iter().any(|k| k == s)) {
                    selectors.insert(0, own.into());
                }
                dkim::find(name, &selectors, &nonsense(), ask)
            });
            let (policy, reports) = at_once(
                || policy::read(name, &hosts, ask, web::policy),
                || policy::TlsReports::read(name, ask),
            );
            (e.policy, e.reports) = (Some(policy), Some(reports));
            (e.receiving, e.reach) = receiving.join().unwrap();
            e.sending = Some(sending.join().unwrap());
            let (spf, senders) = spf.join().unwrap();
            (e.spf, e.senders) = (Some(spf), senders);
            let (dmarc, bimi) = dmarc.join().unwrap();
            (e.dmarc, e.bimi) = (Some(dmarc), Some(bimi));
            let keys = keys.join().unwrap();
            let found = |s: &str| keys.iter().flatten().any(|k| k.selector == s);
            e.missed = (selector.filter(|s| keys.is_some() && !found(s))).map(str::to_string);
            e.keys = Some(keys);
        });
        e.route = Some(route);
        e.domain = domain;
        e
    }

    pub fn headline(&self) -> Headline {
        headline::Email {
            domain: &self.domain,
            route: self.route.as_ref().unwrap_or(&Route::Unanswered),
            reach: self.reach,
            sending: self.sending.as_ref().unwrap_or(&sending::Reading::NotFound),
            spf: self.spf.as_ref().and_then(Option::as_ref),
            dmarc: self.dmarc.as_ref().unwrap_or(&dmarc::Reading::Unanswered),
            policy: self.policy.as_ref().unwrap_or(&policy::Reading::Unanswered),
            bimi: self.bimi.as_ref().unwrap_or(&bimi::Reading::Unanswered),
        }
        .headline()
    }

    pub fn parts(&self) -> Map<String, Json> {
        let mut out = Map::new();
        let mut add = |name: &str, part: Option<Json>| {
            out.extend(part.map(|p| (name.to_string(), p)));
        };
        add("mail_route", self.route.as_ref().map(|r| json!(r)));
        add("mail_reach", self.reach.map(|r| json!(r)));
        add("sending", self.sending.as_ref().map(|s| json!(s)));
        let spf = self.spf.as_ref();
        add(
            "spf",
            spf.map(|s| s.as_ref().map_or_else(unanswered, |s| json!(s))),
        );
        add("spf_senders", self.senders.as_ref().map(|s| json!(s)));
        add("dmarc", self.dmarc.as_ref().map(|d| json!(d)));
        let keys = self.keys.as_ref();
        add(
            "dkim",
            keys.map(|k| k.as_ref().map_or_else(unanswered, |k| json!(k))),
        );
        add("mta_sts", self.policy.as_ref().map(|p| json!(p)));
        add("tls_reports", self.reports.as_ref().map(|r| json!(r)));
        add("bimi", self.bimi.as_ref().map(|b| json!(b)));
        out
    }

    pub fn page(&self, page: &mut Page) {
        if let Some(reading) = &self.sending {
            sending_part(page, reading);
        }
        self.receiving(page);
        self.encryption(page);
        page.part(&format!("Who may send as {}", self.domain));
        if let Some(spf) = &self.spf {
            spf_check(page, spf.as_ref(), &self.domain);
        }
        if let Some(dmarc) = &self.dmarc {
            dmarc_check(page, dmarc);
        }
        self.dkim(page);
        if let Some(senders) = &self.senders {
            senders_part(page, senders, &self.domain);
        }
        if let Some(bimi) = &self.bimi {
            logo(page, bimi);
        }
    }

    fn receiving(&self, page: &mut Page) {
        page.part("Receiving, port 25");
        match self.route {
            Some(Route::Refused) => return page.note("The domain says it takes no mail."),
            Some(Route::Unanswered) => return page.note("The lookup went unanswered."),
            _ => {}
        }
        let blocked = self.reach == Some(Reach::NetworkBlocks);
        for (server, reading) in &self.receiving {
            let (level, said) = match reading {
                ServerReading::Greeted { encrypts: true } => (Level::Fine, "encrypts"),
                ServerReading::Greeted { encrypts: false } => (Level::Warn, "doesn't encrypt"),
                ServerReading::TurnedAway => (Level::Fine, "answers but turns this network away"),
                ServerReading::NoAddress => (Level::Bad, "this name has no address"),
                _ if blocked => (Level::Unknown, "couldn't be tested"),
                _ => (Level::Bad, "no answer"),
            };
            let detail = format!("Priority {}, {said}", server.preference);
            page.check(level, &server.host, &detail);
        }
        if self.route == Some(Route::Itself) {
            page.note("There is no MX record, so mail goes to the domain's own address.");
        }
        if blocked {
            page.note(
                "A mail server known to be up didn't answer either, so this network blocks port \
                 25. Most home and cellular networks do.",
            );
        }
    }

    /// What the domain asks of senders about encryption. Both are optional, so their absence
    /// isn't a warning.
    fn encryption(&self, page: &mut Page) {
        use policy::{Failure, Mode, Reading, TlsReports};
        page.part("Encryption policy");
        let (level, said) = match self.policy.as_ref().unwrap_or(&Reading::Unanswered) {
            Reading::Unanswered => (Level::Unknown, "The lookup went unanswered".into()),
            Reading::None => (
                Level::Unknown,
                "Not set up, so senders may deliver without encryption".into(),
            ),
            Reading::BadRecord => (
                Level::Warn,
                "The DNS record isn't valid, so senders ignore the policy".into(),
            ),
            Reading::NoPolicy { why } => {
                let what = match why {
                    Failure::Unreachable => "didn't answer".into(),
                    Failure::BadCertificate => "has a certificate that isn't trusted".into(),
                    Failure::Status(code) => format!("answered with status {code}"),
                    Failure::Invalid => "holds a policy that isn't valid".into(),
                };
                let said = format!(
                    "mta-sts.{} {what}, so new senders ignore the policy",
                    self.domain
                );
                (Level::Warn, said)
            }
            Reading::Found(p) => {
                let what = match p.mode {
                    Mode::Enforce => "Senders must encrypt",
                    Mode::Testing => "Being tested: senders report problems but still deliver",
                    Mode::None => "Turned off",
                };
                if p.missing.is_empty() {
                    (Level::Fine, what.into())
                } else {
                    let missing = listed(&p.missing, LISTED);
                    let level = match p.mode {
                        Mode::Enforce => Level::Bad,
                        _ => Level::Warn,
                    };
                    (level, format!("{what}.\nIt leaves out {missing}."))
                }
            }
        };
        page.check(level, "MTA-STS", &said);
        let (level, said) = match self.reports.as_ref().unwrap_or(&TlsReports::Unanswered) {
            TlsReports::Unanswered => (Level::Unknown, "The lookup went unanswered".into()),
            TlsReports::None => (
                Level::Unknown,
                "Not set up, so nobody hears of failed encryption".into(),
            ),
            TlsReports::BadRecord => (
                Level::Warn,
                "The DNS record isn't valid, so senders ignore it".into(),
            ),
            TlsReports::Found { to } => (Level::Fine, format!("Sent to {}", listed(to, LISTED))),
        };
        page.check(level, "TLS reports", &said);
    }

    fn dkim(&self, page: &mut Page) {
        let Some(keys) = &self.keys else { return };
        let (level, said) = match keys.as_deref() {
            None => (Level::Unknown, "The lookup went unanswered".into()),
            Some([]) => (
                Level::Unknown,
                "No key under the common selectors. DNS can't list the others, so name one with \
                 --selector."
                    .into(),
            ),
            Some(keys) => {
                let shown = |k: &dkim::Key| {
                    let state = match k {
                        k if k.revoked => " (revoked)",
                        k if k.testing => " (testing)",
                        _ => "",
                    };
                    format!("{}{state}", k.selector)
                };
                let level = if keys.iter().any(|k| !k.revoked) {
                    Level::Fine
                } else {
                    Level::Warn
                };
                let keys: Vec<String> = keys.iter().map(shown).collect();
                (level, format!("Keys: {}", keys.join(", ")))
            }
        };
        page.check(level, "DKIM", &said);
        if let Some(selector) = &self.missed {
            page.check(Level::Warn, selector, "No DKIM key under this selector");
        }
    }
}

fn sending_part(page: &mut Page, reading: &sending::Reading) {
    use sending::{Reading, Security};
    page.part("Sending, over TLS");
    let port = |s: &sending::Server| {
        let security = match s.security {
            Security::Tls => "TLS",
            Security::StartTls => "STARTTLS",
        };
        format!("Port {}, {security}", s.port)
    };
    let (level, name, said) = match reading {
        Reading::Secure { server: s } => (
            Level::Fine,
            s.host.as_str(),
            format!("{}, certificate trusted", port(s)),
        ),
        Reading::BadCertificate { server: s } => (
            Level::Warn,
            s.host.as_str(),
            format!("{}, certificate not trusted", port(s)),
        ),
        Reading::NoTls { server: s } => (
            Level::Warn,
            s.host.as_str(),
            format!("Port {} doesn't offer TLS", s.port),
        ),
        Reading::Silent { server: s } => (
            Level::Warn,
            s.host.as_str(),
            format!("No answer on port {}", s.port),
        ),
        Reading::NotFound => (
            Level::Unknown,
            "Not found",
            "The domain doesn't publish its sending server, and the usual names didn't answer on \
             ports 465 and 587."
                .into(),
        ),
        Reading::None => (
            Level::Unknown,
            "None",
            "The domain says it has no sending server.".into(),
        ),
    };
    page.check(level, name, &said);
}

fn spf_check(page: &mut Page, spf: Option<&Spf>, domain: &str) {
    let Some(s) = spf else {
        return page.check(Level::Unknown, "SPF", "The lookup went unanswered");
    };
    let Some(record) = &s.record else {
        return page.check(Level::Warn, "SPF", "No record");
    };
    let rest = match s.rest {
        Some(Sign::Fail) => "Others are refused.",
        Some(Sign::SoftFail) => "Others are marked suspicious.",
        Some(Sign::Neutral) | None => "Says nothing about others.",
        Some(Sign::Pass) => "Lets anyone send.",
    };
    let mut lines = vec![];
    let mut summary = rest.to_string();
    if !s.includes.is_empty() {
        summary = format!("Includes {}. {rest}", listed(&s.includes, LISTED));
    }
    // Counting stops at the limit, and the problem says so.
    if !s.problems.contains(&Problem::TooManyLookups) {
        summary += &format!(" {} of 10 lookups used.", s.lookups);
    }
    lines.push(summary);
    lines.extend(
        s.problems
            .iter()
            .map(|p| format!("{}.", p.explained(domain))),
    );
    lines.push(record.clone());
    let level = if s.problems.is_empty() && s.rest != Some(Sign::Pass) {
        Level::Fine
    } else {
        Level::Warn
    };
    page.check(level, "SPF", &lines.join("\n"));
}

fn dmarc_check(page: &mut Page, reading: &dmarc::Reading) {
    use dmarc::{Policy, Reading};
    let (level, said) = match reading {
        Reading::Unanswered => (Level::Unknown, "The lookup went unanswered".into()),
        Reading::Missing => (Level::Warn, "No record".into()),
        Reading::Several { at } => (
            Level::Warn,
            format!("{at} has more than one record, so receivers use none"),
        ),
        Reading::Found(d) => {
            let (level, what) = match d.policy {
                Policy::None => (Level::Warn, "Failing mail is delivered anyway."),
                Policy::Quarantine => (Level::Fine, "Failing mail goes to spam."),
                Policy::Reject => (Level::Fine, "Failing mail is refused."),
            };
            let mut said = what.to_string();
            if d.testing {
                said += " Marked as a test, so not fully enforced.";
            }
            if !d.reports {
                said += " Nobody gets the reports.";
            }
            (level, format!("{said}\n{}", d.record))
        }
    };
    page.check(level, "DMARC", &said);
}

fn senders_part(page: &mut Page, senders: &Senders, domain: &str) {
    page.part("Servers SPF allows");
    if senders.lets_everyone_send() {
        let said =
            format!("A record below ends in +all, so mail from any server passes SPF as {domain}");
        page.check(Level::Warn, "Everyone may send", &said);
    }
    for source in &senders.sources {
        let about = [
            companies::sender(&source.name).map(str::to_string),
            source.via.as_ref().map(|v| format!("included by {v}")),
        ];
        let about: Vec<String> = about.into_iter().flatten().collect();
        let mut name = source.name.clone();
        if !about.is_empty() {
            name += &format!(" ({})", about.join(", "));
        }
        page.item(&name, &source.lines().join("\n"));
    }
    if senders.is_cut {
        page.note("Too long to list whole");
    }
}

/// The logo inboxes may show beside the domain's mail. Optional, so its absence isn't a warning.
fn logo(page: &mut Page, reading: &bimi::Reading) {
    use bimi::{Evidence, Fault, Logo, Reading, Revocation, unfetched};
    page.part("Brand logo, BIMI");
    let (level, said) = match reading {
        Reading::Unanswered => (Level::Unknown, "The lookup went unanswered".into()),
        Reading::None => (
            Level::Unknown,
            "Not set up, so inboxes show no logo of the domain's choosing".into(),
        ),
        Reading::Several { at } => (
            Level::Warn,
            format!("{at} has more than one, so inboxes use none"),
        ),
        Reading::Declined { per_sender: true } => (
            Level::Fine,
            "The domain asks for a logo only on mail from some of its addresses".into(),
        ),
        Reading::Declined { .. } => (Level::Fine, "The domain asks for no logo".into()),
        Reading::BadRecord => (Level::Warn, "It isn't valid, so inboxes ignore it".into()),
        Reading::Found(b) => match (&b.gap, &b.blocker) {
            (Some(_), Some(why)) => (
                Level::Warn,
                format!("{why}, so inboxes won't show the logo\n{}", b.record),
            ),
            _ => (
                Level::Fine,
                format!("Asks inboxes to show a logo\n{}", b.record),
            ),
        },
    };
    page.check(level, "Record", &said);
    let Reading::Found(b) = reading else { return };
    let sentences = |all: Vec<String>| {
        let all: Vec<String> = all.into_iter().map(|s| format!("{s}.")).collect();
        all.join("\n")
    };
    let (level, said) = match &b.logo {
        Logo::Failed { failed } => (Level::Warn, format!("It {}", unfetched(failed))),
        Logo::Read(l) if l.problems.is_empty() => {
            (Level::Fine, "In the form inboxes accept".into())
        }
        Logo::Read(l) => (
            Level::Warn,
            sentences(l.problems.iter().map(|p| p.explained()).collect()),
        ),
    };
    page.check(level, "Logo", &said);
    match &b.certificate {
        Evidence::None => page.check(
            Level::Unknown,
            "Certificate",
            "None. Some inboxes, Gmail and Apple Mail among them, show only logos that have one",
        ),
        Evidence::Failed { failed } => {
            let said = format!("It {}", unfetched(failed));
            page.check(Level::Warn, "Certificate", &said);
        }
        Evidence::Read {
            certificate: c,
            faults,
            revocation,
        } => {
            let name = match c.kind {
                mark::Kind::Verified => "Verified Mark Certificate",
                mark::Kind::Common => "Common Mark Certificate",
            };
            if faults.is_empty() {
                let clear = match revocation {
                    Revocation::Clear => ", and not revoked",
                    _ => "",
                };
                let said =
                    format!("Signed by a known issuer, for this domain and this logo{clear}");
                page.check(Level::Fine, name, &said);
            } else {
                let faults = faults.iter().map(|f| f.explained(&b.from)).collect();
                page.check(Level::Warn, name, &sentences(faults));
            }
            page.fact("For", c.organization.as_slice());
            page.fact("Mark", c.mark.as_slice());
            page.fact("Issued by", c.issuer.as_slice());
            page.fact("Expires", &[lookups::Day::of(c.expires).to_string()]);
            if *revocation == Revocation::Unknown && !faults.contains(&Fault::Untrusted) {
                page.note("Whether it was revoked couldn't be checked.");
            }
        }
    }
}

/// An address, or a name on the person's own network: no domain, so only its mail server. Most
/// take no mail, so silence isn't a fault.
pub fn place(host: &str) -> (Headline, Reach) {
    let server = Server {
        host: host.into(),
        preference: 0,
    };
    let (read, reach) = receive(vec![server]);
    let reach = reach.expect("a server was tried");
    let (level, title, note) = match read[0].1 {
        ServerReading::Greeted { encrypts: true } => (Level::Fine, "Takes mail", "It encrypts"),
        ServerReading::Greeted { encrypts: false } => {
            (Level::Warn, "Takes mail", "It doesn't encrypt")
        }
        ServerReading::TurnedAway => (
            Level::Fine,
            "Runs a mail server",
            "It answers, but turns this network away",
        ),
        ServerReading::NoAddress => (Level::Unknown, "No address", "This name has no address"),
        ServerReading::Refused => (
            Level::Unknown,
            "Doesn't run a mail server",
            "It refuses connections on port 25",
        ),
        ServerReading::Silent if reach == Reach::NetworkBlocks => (
            Level::Unknown,
            "Couldn't be tested",
            "This network blocks port 25, as most home and cellular networks do",
        ),
        ServerReading::Silent => (
            Level::Unknown,
            "No mail server answers here",
            "Nothing answered on port 25",
        ),
    };
    let headline = Headline {
        level,
        title: title.into(),
        note: note.into(),
    };
    (headline, reach)
}

pub fn run(target: &Chosen, selector: Option<&str>) -> Outcome {
    let host = target.host.to_string();
    let mut page = Page::new(mode::color());
    let (headline, parts) = if mode::has_domain(target) {
        let found = Email::look_up(&host, selector);
        let headline = found.headline();
        page.headline(&headline);
        found.page(&mut page);
        (headline, found.parts())
    } else {
        let (headline, reach) = place(&host);
        page.headline(&headline);
        page.note("SPF, DMARC and DKIM belong to domains. Give one to check them.");
        let parts = Map::from_iter([("mail_reach".to_string(), json!(reach))]);
        (headline, parts)
    };
    Outcome {
        level: headline.level,
        record: mode::record("email", Some(target), Some(&headline), parts),
        text: page.text(),
    }
}
