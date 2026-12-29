//! `domain`: who runs it, and whether the domain is in order (spec `rules/domain.md`).

use crate::{
    mode::{self, Outcome, at_once, unanswered},
    page::Page,
};
use lookups::{
    Answer, Checks, RecordType, Time, Value, Zone,
    built_with::{Kind, Tool},
    certificate::{self, Certificate, Fault},
    companies::{self, MailHost, Party, WebHost},
    contacts::Contacts,
    each,
    headline::{self, Headline, Level},
    listed,
    mail::Route,
    names::{CertificateName, CertificateNames},
    registration::{OwnerReading, Reading as Registration},
    resolvers::{Difference, Dnssec, Forward, NameServer, RegistryMismatch, Spread, SpreadOutcome},
};
use serde_json::{Map, Value as Json, json};
use std::collections::BTreeSet;
use target::Chosen;
use wire::{certificate as tls, dns, registry, web};

/// How many of a list a line names.
const LISTED: usize = 12;
/// How many certificate names are printed; a domain can have thousands.
const NAMES: usize = 50;

/// What was found; a part not looked up is `None`.
#[derive(Default)]
pub struct Domain {
    pub host: String,
    pub port: u16,
    pub zone: Option<Zone>,
    pub registration: Option<Registration>,
    /// `None` too where there is no registration to have them.
    pub contacts: Option<Contacts>,
    pub servers: Option<Vec<(String, NameServer)>>,
    pub dnssec: Option<Dnssec>,
    /// `None` inside when the domain's own servers didn't answer.
    pub spread: Option<Option<Vec<Spread>>>,
    pub certificate: Option<certificate::Reading>,
    /// Empty when the name has none.
    pub addresses: Option<Vec<String>>,
    pub owner: Option<OwnerReading>,
    pub web: Option<WebHost>,
    pub route: Option<Route>,
    pub mail: Option<MailHost>,
    pub page: Option<web::FrontPage>,
    /// `None` inside when the index didn't answer.
    pub names: Option<Option<CertificateNames>>,
    /// The zone's own, then those of `host` where it is another name.
    pub records: Option<Vec<(String, RecordType, Answer)>>,
}

impl Domain {
    fn zone(&self) -> &str {
        match &self.zone {
            Some(Zone::Zone { zone }) => zone,
            _ => &self.host,
        }
    }

    pub fn look_up(host: &str, port: u16) -> Domain {
        let ask = &dns::ask;
        let found = Zone::find(host, ask);
        let mut d = Domain {
            host: host.into(),
            port,
            zone: Some(found.clone()),
            ..Domain::default()
        };
        let Zone::Zone { zone } = &found else {
            return d;
        };
        std::thread::scope(|s| {
            let registration = s.spawn(|| registry::registration(zone));
            let dnssec = s.spawn(|| Dnssec::read(zone, &dns::exchange));
            let certificate = s.spawn(|| tls::read(host, port));
            let page = s.spawn(|| web::front_page(host, port));
            let headers = s.spawn(|| web::headers(host, port));
            let names = s.spawn(|| web::certificate_names(zone));
            let mail = s.spawn(|| mail(zone));
            let servers = s.spawn(|| {
                let names = name_servers(zone);
                let (servers, spread) = at_once(
                    || each(&names, |n| (n.clone(), dns::name_server(n, zone))),
                    || Spread::read(host, &names, &dns::exchange),
                );
                (servers, spread)
            });
            let records = s.spawn(|| records(host, zone));
            let web = s.spawn(|| {
                let (v4, v6) = at_once(|| ask(host, RecordType::A), || ask(host, RecordType::Aaaa));
                let forward = Forward::new(host, &[v4.records(), v6.records()].concat());
                let owner = forward.addresses.first().map(|a| registry::owner(a));
                (forward, owner)
            });
            let (forward, owner) = web.join().unwrap();
            let network = match &owner {
                Some(OwnerReading::Found(o)) => Some(o.name.as_str()),
                _ => None,
            };
            let headers = headers.join().unwrap();
            d.web = (!forward.addresses.is_empty())
                .then(|| WebHost::new(&forward.chain, &headers, network));
            d.addresses = Some(forward.addresses);
            d.owner = owner;
            let (registration, contacts) = registration.join().unwrap();
            (d.registration, d.contacts) = (Some(registration), contacts);
            d.dnssec = Some(dnssec.join().unwrap());
            d.certificate = Some(certificate.join().unwrap());
            d.page = Some(page.join().unwrap());
            d.names = Some(names.join().unwrap());
            let (route, mail) = mail.join().unwrap();
            (d.route, d.mail) = (Some(route), mail);
            let (servers, spread) = servers.join().unwrap();
            (d.servers, d.spread) = (Some(servers), Some(spread));
            d.records = Some(records.join().unwrap());
        });
        d
    }

    fn mismatch(&self) -> Option<RegistryMismatch> {
        let Some(Registration::Found(r)) = &self.registration else {
            return None;
        };
        let servers = self.servers.iter().flatten();
        let servers: Vec<String> = servers.map(|(host, _)| host.clone()).collect();
        RegistryMismatch::find(&r.name_servers, &servers)
    }

    /// The TXT records of the zone itself.
    fn texts(&self) -> Vec<String> {
        let mut all = self.records.iter().flatten();
        let own = all.find(|(name, kind, _)| name == self.zone() && *kind == RecordType::Txt);
        own.map_or(vec![], |(_, _, answer)| {
            answer.texts().into_iter().map(str::to_string).collect()
        })
    }

    fn dns_hosts(&self) -> Option<Vec<Party>> {
        let servers = self.servers.as_ref()?.iter().map(|(host, _)| host.clone());
        Some(companies::dns_host(
            &servers.collect::<Vec<_>>(),
            self.zone(),
        ))
    }

    pub fn headline(&self, now: Time) -> Headline {
        let (level, title, note) = match &self.zone {
            Some(Zone::Missing) => (
                Level::Bad,
                "The domain doesn't exist",
                format!("{} isn't in any domain that DNS knows", self.host),
            ),
            Some(Zone::Zone { .. }) => {
                let found = headline::Domain {
                    zone: self.zone(),
                    host: &self.host,
                    registration: (self.registration.as_ref()).unwrap_or(&Registration::Unanswered),
                    servers: self.servers.as_deref().unwrap_or_default(),
                    certificate: (self.certificate.as_ref())
                        .unwrap_or(&certificate::Reading::Unanswered),
                    dnssec: self.dnssec.unwrap_or(Dnssec::Unanswered),
                };
                return found.headline(now);
            }
            _ => (
                Level::Unknown,
                "The domain couldn't be checked",
                "The lookup went unanswered".into(),
            ),
        };
        Headline {
            level,
            title: title.into(),
            note,
        }
    }

    pub fn parts(&self, now: Time) -> Map<String, Json> {
        let mut out = Map::new();
        let mut add = |name: &str, part: Option<Json>| {
            out.extend(part.map(|p| (name.to_string(), p)));
        };
        add("zone", self.zone.as_ref().map(|z| json!(z)));
        add("registration", self.registration.as_ref().map(|r| json!(r)));
        let contacts = self.contacts.as_ref().map(|c| match c {
            Contacts::Read(all) => json!(all),
            Contacts::Unanswered => unanswered(),
        });
        add("registration_contacts", contacts);
        if matches!(self.registration, Some(Registration::Found(_))) {
            add("registry_mismatch", Some(json!(self.mismatch())));
        }
        let servers = self.servers.as_ref().map(|all| {
            let one = |(host, outcome): &(String, NameServer)| {
                json!({ "host": host, "outcome": outcome })
            };
            all.iter().map(one).collect::<Json>()
        });
        add("servers", servers);
        add("dnssec", self.dnssec.map(|d| json!(d)));
        let spread = self.spread.as_ref();
        add(
            "spread",
            spread.map(|s| s.as_ref().map_or_else(unanswered, |s| json!(s))),
        );
        add(
            "certificate",
            self.certificate.as_ref().map(|c| certificate_part(c, now)),
        );
        add("web_host", self.web.as_ref().map(|w| json!(w)));
        let known = self.dns_hosts().filter(|hosts| !hosts.is_empty());
        add("dns_host", known.map(|h| json!(h)));
        let mail = match &self.route {
            Some(Route::Unanswered) => Some(unanswered()),
            _ => self.mail.as_ref().map(|m| json!(m)),
        };
        add("mail_host", mail);
        add("network_owner", self.owner.as_ref().map(owner_part));
        if let Some(records) = &self.records {
            add("verified", Some(json!(companies::verified(&self.texts()))));
            add("built_with", self.page.as_ref().map(page_part));
            let all = records.iter().flat_map(|(_, kind, answer)| {
                let own = answer.records().iter().filter(|r| r.kind == *kind);
                own.map(|r| json!({"name": r.name, "type": r.kind, "value": r.value.shown()}))
            });
            add("records", Some(all.collect()));
        }
        let names = self.names.as_ref();
        let names = names.map(|n| n.as_ref().map_or_else(unanswered, names_part));
        out.extend(names.map(|n| ("certificate_names".to_string(), n)));
        out
    }

    pub fn page(&self, page: &mut Page, now: Time) {
        if !matches!(self.zone, Some(Zone::Zone { .. })) {
            return;
        }
        self.who(page);
        if let Some(read) = &self.page {
            built_with(page, read, &self.host);
        }
        if let Some(reading) = &self.registration {
            registration(page, reading);
        }
        if let Some(found) = &self.contacts {
            contacts(page, found);
        }
        if let Some(reading) = &self.certificate {
            certificate_card(page, reading, &self.host, self.port, false, now);
        }
        self.name_servers(page);
        self.spread(page);
        self.records(page);
        if let Some(names) = &self.names {
            certificate_names(page, names.as_ref());
        }
    }

    fn who(&self, page: &mut Page) {
        page.part("Who runs this");
        let mut party = |name: &str, p: &Party| {
            let sure = if p.sure { "" } else { "Probably " };
            page.evidence(name, &format!("{sure}{}", p.name), &p.evidence);
        };
        match (&self.web, self.addresses.as_deref()) {
            (_, Some([])) => page.evidence("Web host", "None", "The name has no address"),
            (
                Some(WebHost {
                    host: Some(h),
                    front,
                }),
                _,
            ) => {
                party("Web host", h);
                if let Some(front) = front {
                    party("In front", front);
                }
            }
            (Some(WebHost { front: Some(f), .. }), _) => {
                let hidden = format!("Hidden behind {}", f.name);
                page.evidence("Web host", &hidden, &f.evidence);
            }
            _ => page.fact("Web host", &["Couldn't tell"]),
        }
        if let (Some(first), Some(owner)) = (self.addresses.iter().flatten().next(), &self.owner) {
            let name = match owner {
                OwnerReading::Found(o) => &o.name,
                OwnerReading::Unlisted => "No registry lists it",
                OwnerReading::Unanswered => "The registry didn't answer",
            };
            page.evidence("IP address", name, first);
        }
        let mut party = |name: &str, p: &Party| {
            let sure = if p.sure { "" } else { "Probably " };
            page.evidence(name, &format!("{sure}{}", p.name), &p.evidence);
        };
        let hosts = self.dns_hosts().unwrap_or_default();
        for (i, p) in hosts.iter().enumerate() {
            party(if i == 0 { "DNS" } else { "" }, p);
        }
        if let Some(m) = &self.mail {
            match (&m.boxes, &m.filter) {
                (Some(boxes), filter) => {
                    party("Mail", boxes);
                    if let Some(filter) = filter {
                        party("Mail filter", filter);
                    }
                }
                (None, Some(f)) => {
                    let hidden = format!("Hidden behind {}", f.name);
                    page.evidence("Mail", &hidden, &f.evidence);
                }
                (None, None) => page.fact("Mail", &["Couldn't tell"]),
            }
            if !m.senders.is_empty() {
                let senders = m.senders.join(", ");
                page.evidence("Also sends", &senders, "Allowed by its SPF record");
            }
        }
        let mail = match &self.route {
            Some(Route::Refused) => Some("Takes no mail"),
            Some(Route::Itself) => Some("No mail servers listed"),
            Some(Route::Unanswered) => Some("The lookup went unanswered"),
            _ => None,
        };
        if hosts.is_empty() {
            page.fact("DNS", &["Couldn't tell"]);
        }
        if let Some(mail) = mail {
            page.fact("Mail", &[mail]);
        }
        let registrar = match &self.registration {
            Some(Registration::Found(r)) => r.registrar.as_deref().unwrap_or("Not named"),
            Some(Registration::NotOffered | Registration::Withheld) => {
                "Not published by this registry"
            }
            Some(Registration::Missing) => "The registry has no record of it",
            _ => "The registry didn't answer",
        };
        page.fact("Registrar", &[registrar]);
        let verified = companies::verified(&self.texts());
        if !verified.is_empty() {
            let why = "Its TXT records prove control of the domain to these. \
                       Some may no longer be used.";
            page.evidence("Verified with", &verified.join(", "), why);
        }
    }

    fn name_servers(&self, page: &mut Page) {
        page.part("Name servers, asked directly");
        let servers = self.servers.as_deref().unwrap_or_default();
        if servers.is_empty() {
            page.note("None were found.");
        }
        for (host, outcome) in servers {
            let (level, said) = match outcome {
                NameServer::Answered => (Level::Fine, "Answered"),
                NameServer::WrongReply => (Level::Unknown, "Answers, but not for this domain"),
                NameServer::Silent => (Level::Unknown, "No answer"),
            };
            page.check(level, host, said);
        }
        if let Some(m) = self.mismatch() {
            let only = |names: &[String], place: &str| {
                let names = listed(names, LISTED);
                (!names.is_empty()).then(|| format!("Only in {place}: {names}"))
            };
            let parts = [
                only(&m.only_registry, "the registration"),
                only(&m.only_domain, "the NS records"),
            ];
            let parts: Vec<String> = parts.into_iter().flatten().collect();
            let title = "The registration doesn't match";
            page.check(Level::Warn, title, &parts.join(". "));
        }
        let (level, said) = match self.dnssec {
            Some(Dnssec::Signed) => (Level::Fine, "Signed, and the signatures hold"),
            Some(Dnssec::Unsigned) => (Level::Unknown, "Not signed"),
            Some(Dnssec::Incomplete) => (
                Level::Warn,
                "Signed, but the registry has no DS record for it, so nobody checks the signatures",
            ),
            Some(Dnssec::Broken) => (
                Level::Bad,
                "The signatures don't hold, so resolvers that check them refuse to answer",
            ),
            _ => (Level::Unknown, "The lookup went unanswered"),
        };
        page.check(level, "DNSSEC", said);
    }

    fn spread(&self, page: &mut Page) {
        let Some(spread) = &self.spread else { return };
        page.part("Public resolvers, against the name servers");
        let Some(spread) = spread else {
            page.note("The name servers didn't answer, so there is nothing to compare with.");
            return;
        };
        let mut differs = false;
        for s in spread {
            match &s.outcome {
                SpreadOutcome::Same => {
                    page.check(Level::Fine, &s.resolver, "Same as the name servers");
                }
                SpreadOutcome::Pool => page.check(
                    Level::Fine,
                    &s.resolver,
                    "Other addresses, from the same pool as the name servers'",
                ),
                SpreadOutcome::Unanswered => page.check(Level::Unknown, &s.resolver, "No answer"),
                SpreadOutcome::Different { differences } => {
                    differs = true;
                    let all: Vec<String> = differences.iter().map(difference).collect();
                    page.check(Level::Unknown, &s.resolver, &all.join("\n"));
                }
            }
        }
        if differs {
            page.note(
                "After a change, old answers last until they expire. Some sites answer each \
                 place differently on purpose.",
            );
        }
    }

    fn records(&self, page: &mut Page) {
        let mut shown = None;
        for (name, kind, answer) in self.records.iter().flatten() {
            if shown != Some(name) {
                page.part(&format!("Records of {name}"));
                shown = Some(name);
            }
            let first = |r: &lookups::Record| match r.value {
                Value::Mail { preference, .. } => preference,
                _ => 0,
            };
            let values: Vec<String> = match answer {
                Answer::None => vec!["None".into()],
                Answer::Failed => vec!["No answer".into()],
                Answer::Records(all) => {
                    let own = all.iter().filter(|r| r.kind == *kind);
                    let mut own: Vec<&lookups::Record> = own.collect();
                    own.sort_by_key(|r| first(r));
                    own.iter().map(|r| r.value.shown()).collect()
                }
            };
            page.fact(&mode::spelled(kind).to_uppercase(), &values);
        }
    }
}

fn names_part(found: &CertificateNames) -> Json {
    let one = |n: &CertificateName| match n.seen() {
        Some(day) => json!({"name": n.name, "seen": day}),
        None => json!(n),
    };
    json!({"names": found.names.iter().map(one).collect::<Json>(), "more": found.more})
}

fn certificate_names(page: &mut Page, found: Option<&CertificateNames>) {
    page.part("Certificate names");
    let Some(CertificateNames { names, more }) = found else {
        page.note("The certificate index didn't answer.");
        return;
    };
    if names.is_empty() {
        page.note("None were found.");
    }
    for n in names.iter().take(NAMES) {
        let by = [&n.organization, &n.issuer]
            .into_iter()
            .find(|i| !i.is_empty());
        let by = by.map_or(String::new(), |i| format!("{i}, "));
        let known = match n.seen() {
            Some(day) => format!("Seen {day}"),
            None => format!("{by}until {}", n.expires),
        };
        page.item(&n.name, &known);
    }
    let (count, left) = (names.len(), names.len().saturating_sub(NAMES));
    match (left, more) {
        (0, false) => {}
        (_, false) => page.note(&format!("And {left} more of {count}; --json has them.")),
        (_, true) => page.note(&format!(
            "And more: these are the first of {count} read, which --json has, and there are others."
        )),
    }
    page.note(
        "From public certificates. The list isn't complete, and a name here may not be in use.",
    );
}

fn name_servers(zone: &str) -> Vec<String> {
    let answer = dns::ask(zone, RecordType::Ns);
    let names = answer.records().iter().filter_map(|r| match &r.value {
        Value::Host(h) if r.kind == RecordType::Ns && !h.is_empty() => Some(h.clone()),
        _ => None,
    });
    let names: BTreeSet<String> = names.collect();
    let most = Checks::get().limits.servers;
    names.into_iter().take(most).collect()
}

/// The zone's records, then those of `host` where it is another name.
fn records(host: &str, zone: &str) -> Vec<(String, RecordType, Answer)> {
    use RecordType::*;
    let own = (host != zone).then_some([Cname, A, Aaaa, Mx, Txt]);
    let asked: Vec<(&str, RecordType)> = (own.into_iter().flatten().map(|k| (host, k)))
        .chain([A, Aaaa, Mx, Caa, Soa, Txt].map(|k| (zone, k)))
        .collect();
    let mut all = each(&asked, |(name, kind)| {
        (name.to_string(), *kind, dns::ask(name, *kind))
    });
    // Every name is expected to have an address; the rest are shown where there are any.
    all.retain(|(name, kind, answer)| {
        name == zone || matches!(kind, A | Aaaa) || answer.records().iter().any(|r| r.kind == *kind)
    });
    all
}

fn mail(zone: &str) -> (Route, Option<MailHost>) {
    let ask = &dns::ask;
    let (mut zone, mut route) = (zone.to_string(), Route::read(zone, ask));
    // `www` can be a zone of its own, with the mail at the domain above it.
    if route == Route::Itself
        && let Some((_, above)) = zone.split_once('.')
        && let Zone::Zone { zone: above } = Zone::find(above, ask)
        && let higher @ Route::Servers { .. } = Route::read(&above, ask)
    {
        (zone, route) = (above, higher);
    }
    let Route::Servers { servers } = &route else {
        return (route, None);
    };
    let discover = format!("autodiscover.{zone}");
    let (texts, discover) = at_once(
        || ask(&zone, RecordType::Txt),
        || ask(&discover, RecordType::Cname),
    );
    let texts = texts.texts();
    let spf = texts
        .iter()
        .find(|t| t.to_lowercase().starts_with("v=spf1 "));
    let leads = discover.records().iter().find_map(|r| match &r.value {
        Value::Host(h) => Some(h.as_str()),
        _ => None,
    });
    let servers: Vec<String> = servers.iter().map(|s| s.host.clone()).collect();
    let host = MailHost::new(&servers, &zone, spf.copied(), leads);
    (route, Some(host))
}

fn certificate_part(reading: &certificate::Reading, now: Time) -> Json {
    match reading {
        certificate::Reading::Found(c) => json!(c.judged(now)),
        certificate::Reading::None => json!({"reading": "none"}),
        certificate::Reading::Unanswered => unanswered(),
    }
}

fn owner_part(reading: &OwnerReading) -> Json {
    match reading {
        OwnerReading::Found(o) => json!(o),
        OwnerReading::Unlisted => Json::Null,
        OwnerReading::Unanswered => unanswered(),
    }
}

fn page_part(page: &web::FrontPage) -> Json {
    match page {
        web::FrontPage::Read(tools, _) => json!(tools),
        web::FrontPage::Refused(status) => json!({"reading": "refused", "status": status}),
        web::FrontPage::NotHtml => json!({"reading": "not-html"}),
        web::FrontPage::Unanswered => unanswered(),
    }
}

/// Only the values one side has and the other lacks: a site can have dozens in common.
fn difference(d: &Difference) -> String {
    let only = |these: &[String], those: &[String]| {
        let mut only: Vec<String> = these.to_vec();
        only.retain(|v| !those.contains(v));
        only.sort();
        only.dedup();
        (!only.is_empty()).then(|| listed(&only, 2))
    };
    let (extra, missing) = (only(&d.resolver, &d.servers), only(&d.servers, &d.resolver));
    let says = match (extra, missing) {
        (Some(e), Some(m)) => format!("says {e}, the name servers say {m}"),
        (Some(e), None) if d.servers.is_empty() => {
            format!("says {e}, the name servers say nothing")
        }
        (Some(e), None) => format!("also says {e}"),
        (None, Some(m)) if d.resolver.is_empty() => {
            format!("says nothing, the name servers say {m}")
        }
        (None, m) => format!("leaves out {}", m.unwrap_or_default()),
    };
    let kept = d.ttl.map(|s| format!(". It may keep that for {s} s"));
    format!(
        "{}: {says}{}",
        mode::spelled(&d.kind).to_uppercase(),
        kept.unwrap_or_default()
    )
}

fn built_with(page: &mut Page, read: &web::FrontPage, host: &str) {
    let last = match read {
        web::FrontPage::Read(_, last) if last != host => format!(", from {last}"),
        _ => String::new(),
    };
    page.part(&format!("Built with{last}"));
    let tools = match read {
        web::FrontPage::Read(tools, _) => tools,
        web::FrontPage::Refused(status) => {
            return page.note(&format!(
                "The site didn't give its front page (status {status}). Some turn away anything \
                 but a browser."
            ));
        }
        web::FrontPage::NotHtml => return page.note("Its front page isn't HTML."),
        web::FrontPage::Unanswered => {
            return page.note("Its front page couldn't be read over HTTPS.");
        }
    };
    if tools.is_empty() {
        page.note("Nothing on its front page says.");
    }
    for (kind, title) in [
        (Kind::Site, "Site"),
        (Kind::Plugin, "Plugins"),
        (Kind::Framework, "Framework"),
        (Kind::Build, "Build tool"),
        (Kind::Library, "Libraries"),
        (Kind::Service, "Services"),
        (Kind::Server, "Server"),
        (Kind::Leftover, "Left behind"),
    ] {
        let of_kind = tools.iter().filter(|t| t.kind == kind);
        for (i, t) in of_kind.enumerate() {
            page.evidence(if i == 0 { title } else { "" }, &tool(t), &t.evidence);
        }
    }
}

fn tool(t: &Tool) -> String {
    let sure = if t.sure { "" } else { "Probably " };
    let version = t.version.as_ref().map(|v| format!(" {v}"));
    format!("{sure}{}{}", t.name, version.unwrap_or_default())
}

fn registration(page: &mut Page, reading: &Registration) {
    page.part("Registration");
    match reading {
        Registration::Missing => page.note("The registry has no record of it."),
        Registration::Unanswered => page.note("The registry didn't answer."),
        Registration::NotOffered => {
            page.note("This registry offers neither RDAP nor whois, so its details can't be read.")
        }
        Registration::Withheld => {
            page.note("This registry's whois server doesn't give details to programs.");
        }
        Registration::Found(r) => {
            page.fact("Registrar", r.registrar.as_slice());
            let day = |d: Option<lookups::Day>| d.map(|d| d.to_string());
            page.fact("Expires", day(r.expires).as_slice());
            page.fact("Registered", day(r.registered).as_slice());
            page.fact("Status", &r.status);
        }
    }
}

fn contacts(page: &mut Page, found: &Contacts) {
    page.part("Contacts");
    let all = match found {
        Contacts::Unanswered => return page.note("The registrar didn't answer."),
        Contacts::Read(all) if all.is_empty() => return page.note("Not public."),
        Contacts::Read(all) => all,
    };
    for c in all {
        let roles: Vec<String> = c.roles.iter().map(mode::spelled).collect();
        let mut title = roles.join(", ");
        title[..1].make_ascii_uppercase();
        let details = [
            &c.name,
            &c.organization,
            &c.address,
            &c.email,
            &c.phone,
            &c.form,
        ];
        let details: Vec<&str> = details.into_iter().flatten().map(String::as_str).collect();
        page.item(&title, &details.join("\n"));
    }
}

/// `lenient`: reached by address or on the person's own network, where a certificate that doesn't
/// fit is usual.
fn certificate_card(
    page: &mut Page,
    reading: &certificate::Reading,
    host: &str,
    port: u16,
    lenient: bool,
    now: Time,
) {
    page.part(&format!("Web certificate, port {port}"));
    let c: &Certificate = match reading {
        certificate::Reading::None => return page.note("Nothing here serves HTTPS."),
        certificate::Reading::Unanswered => {
            return page.note("Nothing answered with a certificate.");
        }
        certificate::Reading::Found(c) => c,
    };
    let refused = if lenient { Level::Warn } else { Level::Bad };
    let unfit = if lenient { Level::Unknown } else { Level::Bad };
    let accepted = format!("Browsers accept it for {host}");
    let (level, title, detail) = match c.fault(now) {
        None if c.ends_soon(now) => (Level::Warn, "Valid, but ends soon", accepted),
        None => (Level::Fine, "Valid", accepted),
        Some(Fault::Expired) => (refused, "Expired", "Browsers refuse it".into()),
        Some(Fault::NotYetValid) => (refused, "Not valid yet", "Browsers refuse it".into()),
        Some(Fault::Untrusted) => {
            let why = if lenient {
                "Usual for a router or NAS, which signs its own"
            } else {
                "It isn't signed by anyone this computer trusts"
            };
            (unfit, "Not trusted", why.into())
        }
        Some(Fault::WrongName) => {
            let why = if lenient {
                "Usual for an address: certificates are mostly for names".into()
            } else {
                format!("Browsers warn that it isn't for {host}")
            };
            (unfit, "For another name", why)
        }
    };
    page.check(level, title, &detail);
    let judged = c.judged(now);
    page.fact("For", &[judged.subject]);
    page.fact("Issued by", judged.issuer.as_slice());
    page.fact("Expires", &[judged.expires.to_string()]);
}

/// An address, or a name on the person's own network: no domain, but a few of the same questions.
pub struct Place {
    pub host: String,
    pub port: u16,
    pub local: bool,
    pub reverse: Option<String>,
    /// `None` on the person's own network.
    pub owner: Option<OwnerReading>,
    pub certificate: certificate::Reading,
}

impl Place {
    pub fn look_up(target: &Chosen, port: u16) -> Place {
        let host = target.host.to_string();
        let local = target.is_local();
        let address = host.parse().ok();
        std::thread::scope(|s| {
            let reverse = s.spawn(|| address.and_then(dns::reverse));
            let owner = s.spawn(|| (!local).then(|| registry::owner(&host)));
            let certificate = tls::read(&host, port);
            Place {
                host: host.clone(),
                port,
                local,
                reverse: reverse.join().unwrap(),
                owner: owner.join().unwrap(),
                certificate,
            }
        })
    }

    pub fn headline(&self, now: Time) -> Headline {
        match &self.owner {
            Some(owner) => headline::address(&self.host, owner, &self.certificate, now),
            None => Headline {
                level: Level::Fine,
                title: "This is on your own network".into(),
                note: "It has no public domain to look up".into(),
            },
        }
    }

    pub fn parts(&self, now: Time) -> Map<String, Json> {
        let mut out = Map::new();
        let certificate = certificate_part(&self.certificate, now);
        out.insert("certificate".into(), certificate);
        out.extend((self.owner.as_ref()).map(|o| ("network_owner".into(), owner_part(o))));
        out
    }

    pub fn page(&self, page: &mut Page, now: Time) {
        if let Some(owner) = &self.owner {
            page.part("Network");
            match owner {
                OwnerReading::Unlisted => page.note("No registry lists it."),
                OwnerReading::Unanswered => page.note("The registry didn't answer."),
                OwnerReading::Found(o) => {
                    page.fact("Run by", &[&o.name]);
                    let network = o.network.as_ref().filter(|n| **n != o.name);
                    page.fact("Network", network.as_slice());
                    page.fact("Country", o.country.as_slice());
                    page.fact("Addresses", &[format!("{} to {}", o.first, o.last)]);
                }
            }
            let reverse = self.reverse.as_deref().unwrap_or("None");
            page.fact("Reverse name", &[reverse]);
        }
        certificate_card(page, &self.certificate, &self.host, self.port, true, now);
        if !self.local {
            page.note(
                "An address has no registration or name servers of its own. Give a domain to see \
                 those.",
            );
        }
    }
}

/// Where a target's certificate is: the port of an `https` link, else 443.
fn web_port(target: &Chosen) -> u16 {
    match target.web {
        Some(target::Web::Https) => target.port.unwrap_or(443),
        _ => 443,
    }
}

pub fn run(target: &Chosen) -> Outcome {
    let now = model::now() as Time;
    let port = web_port(target);
    let mut page = Page::new(mode::color());
    let (headline, parts) = if mode::has_domain(target) {
        let found = Domain::look_up(&target.host.to_string(), port);
        let headline = found.headline(now);
        page.headline(&headline);
        found.page(&mut page, now);
        (headline, found.parts(now))
    } else {
        let found = Place::look_up(target, port);
        let headline = found.headline(now);
        page.headline(&headline);
        found.page(&mut page, now);
        (headline, found.parts(now))
    };
    Outcome {
        level: headline.level,
        record: mode::record("domain", Some(target), Some(&headline), parts),
        text: page.text(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookups::contacts::{Contact, Role};

    fn printed(found: &Domain) -> String {
        let mut page = Page::new(false);
        found.page(&mut page, 0);
        page.text()
    }

    fn found() -> Domain {
        Domain {
            zone: Some(Zone::Zone {
                zone: "example.com".into(),
            }),
            ..Domain::default()
        }
    }

    #[test]
    fn a_difference_is_told_short() {
        let told = |resolver: &[&str], servers: &[&str], ttl| {
            let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
            difference(&Difference {
                kind: RecordType::A,
                resolver: owned(resolver),
                servers: owned(servers),
                ttl,
            })
        };
        assert_eq!(
            told(&["4", "3", "2", "1", "same"], &["9", "same"], Some(60)),
            "A: says 1, 2 and 2 more, the name servers say 9. It may keep that for 60 s"
        );
        assert_eq!(told(&["1", "2"], &["1"], None), "A: also says 2");
        assert_eq!(told(&["1"], &["1", "2"], None), "A: leaves out 2");
        assert_eq!(
            told(&[], &["1"], None),
            "A: says nothing, the name servers say 1"
        );
        assert_eq!(
            told(&["1"], &[], None),
            "A: says 1, the name servers say nothing"
        );
    }

    #[test]
    fn a_registrar_that_didnt_answer_isnt_no_contacts() {
        let with = |contacts| Domain {
            contacts: Some(contacts),
            ..found()
        };
        let one = Contact {
            roles: vec![Role::Registrant, Role::Technical],
            name: Some("A Person".into()),
            phone: Some("+1.2025550100".into()),
            ..Contact::default()
        };
        let public = printed(&with(Contacts::Read(vec![one])));
        let expected = "Contacts\n  Registrant, technical\n    A Person\n    +1.2025550100\n";
        assert!(public.contains(expected), "{public}");
        assert!(printed(&with(Contacts::Read(vec![]))).contains("Not public."));
        let silent = with(Contacts::Unanswered);
        assert!(printed(&silent).contains("The registrar didn't answer."));
        assert_eq!(
            silent.parts(0)["registration_contacts"]["reading"],
            "unanswered"
        );
    }

    #[test]
    fn a_name_without_its_certificate_is_seen_and_never_expires() {
        let day = |text| lookups::whois::date(text).unwrap();
        let name = CertificateName {
            name: "new.example.com".into(),
            organization: String::new(),
            issuer: String::new(),
            created: day("1970-01-01"),
            expires: day("2026-04-17"),
        };
        let names = CertificateNames {
            names: vec![name],
            more: false,
        };
        let d = Domain {
            names: Some(Some(names)),
            ..found()
        };
        assert!(printed(&d).contains("  new.example.com\n    Seen 2026-04-17\n"));
        let expected = json!([{"name": "new.example.com", "seen": "2026-04-17"}]);
        assert_eq!(d.parts(0)["certificate_names"]["names"], expected);
    }
}
