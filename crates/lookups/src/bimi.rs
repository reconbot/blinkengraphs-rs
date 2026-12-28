//! The logo a domain asks inboxes to show beside its mail, and whether they would: BIMI
//! (https://datatracker.ietf.org/doc/draft-brand-indicators-for-message-identification/,
//! revision 15).

use crate::{
    Ask, RecordType, Time,
    der::Signed,
    dmarc::{self, Policy},
    each, host_name,
    logo::BrandLogo,
    mark::{MarkCertificate, ROOTS, RevocationList, pem},
    policy::Failure,
    tag, tags,
};
use serde::Serialize;
use std::borrow::Cow;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum Reading {
    Found(Box<Bimi>),
    None,
    /// The domain says it takes no part. `per_sender`: except for some of its addresses.
    Declined {
        per_sender: bool,
    },
    /// Two records count as none (section 7.2).
    Several {
        at: String,
    },
    /// No logo is named, or an address isn't an `https` one.
    BadRecord,
    Unanswered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Bimi {
    #[serde(skip)]
    pub record: String,
    /// The domain whose record it is: the one asked about, or the one above it.
    pub from: String,
    pub gap: Option<Gap>,
    pub logo: Logo,
    pub certificate: Evidence,
    /// Why inboxes that go by the standard won't show the logo; `None` when they would, or could.
    pub blocker: Option<String>,
}

/// Why DMARC keeps every inbox from showing the logo (section 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Gap {
    Missing,
    NoAction,
    Subdomains,
    Partial,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Logo {
    Read(BrandLogo),
    Failed { failed: Failure },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Evidence {
    /// The record names no certificate. Some inboxes show the logo anyway.
    None,
    Failed {
        failed: Failure,
    },
    Read {
        #[serde(flatten)]
        certificate: Box<MarkCertificate>,
        faults: Vec<Fault>,
        revocation: Revocation,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Fault {
    Revoked,
    Expired,
    NotYetValid,
    /// Its signatures don't lead to an issuer of such certificates.
    Untrusted,
    NotForMarks,
    WrongDomain,
    NoLogo,
    /// The logo it vouches for breaks the profile.
    BadLogo,
    /// It vouches for another logo than the one the record names.
    OtherLogo,
    /// No proof that it was published, which the profile demands.
    Unlogged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Revocation {
    Clear,
    Revoked,
    Unknown,
}

/// What of the checks needs a network, or cryptography.
pub trait Tools: Sync {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, Failure>;
    fn revocation_list(&self, url: &str) -> Option<Vec<u8>>;
    fn unzip(&self, data: &[u8]) -> Option<Vec<u8>>;
    /// Whether a chain, its own certificate first, leads to one of `mark::ROOTS` at a time.
    fn holds(&self, chain: &[&[u8]], at: Time) -> bool;
    /// Whether the holder of a certificate signed something.
    fn signed(&self, certificate: &[u8], what: &Signed) -> bool;
}

const SELECTOR: &str = "default";

/// Without a message there is no `BIMI-Selector` header or sender, so only the default record is
/// read.
pub fn read(
    domain: &str,
    dmarc: &dmarc::Reading,
    now: Time,
    ask: Ask,
    tools: &dyn Tools,
) -> Reading {
    let mut places = vec![host_name(domain)];
    // DMARC found its record at the Organizational Domain when the domain has none of its own.
    if let dmarc::Reading::Found(d) = dmarc
        && d.from != places[0]
    {
        places.push(d.from.clone());
    }
    for place in &places {
        let answer = ask(&format!("{SELECTOR}._bimi.{place}"), RecordType::Txt);
        if answer.failed() {
            return Reading::Unanswered;
        }
        let mut records = answer.texts();
        records.retain(|r| {
            let tags = tags(r);
            tags.first().is_some_and(|(n, v)| n == "v" && *v == "BIMI1")
        });
        let record = match records[..] {
            [] => continue,
            [record] => record,
            _ => return Reading::Several { at: place.clone() },
        };
        let tags = tags(record);
        let (logo, evidence) = (tag(&tags, "l"), tag(&tags, "a").unwrap_or_default());
        return match logo {
            Some("") if evidence.is_empty() => Reading::Declined {
                per_sender: tag(&tags, "lps").is_some(),
            },
            Some(logo) if is_address(logo) && (evidence.is_empty() || is_address(evidence)) => {
                let (picture, certificate) = check(&places, logo, evidence, now, tools);
                let gap = Gap::of(dmarc);
                Reading::Found(Box::new(Bimi {
                    blocker: blocker(place, gap, &picture, &certificate),
                    record: record.into(),
                    from: place.clone(),
                    gap,
                    logo: picture,
                    certificate,
                }))
            }
            _ => Reading::BadRecord,
        };
    }
    Reading::None
}

fn is_address(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or_default();
    let spaced = |c: char| c.is_whitespace() || c.is_control();
    scheme.eq_ignore_ascii_case("https") && host.contains('.') && !url.contains(spaced)
}

impl Gap {
    fn of(dmarc: &dmarc::Reading) -> Option<Gap> {
        let d = match dmarc {
            dmarc::Reading::Found(d) => d,
            dmarc::Reading::Unanswered => return None,
            _ => return Some(Gap::Missing),
        };
        let tags = tags(&d.record);
        if d.policy == Policy::None {
            Some(Gap::NoAction)
        } else if tag(&tags, "sp").is_some_and(|p| p.eq_ignore_ascii_case("none")) {
            Some(Gap::Subdomains)
        } else if d.policy == Policy::Quarantine && tag(&tags, "pct").is_some_and(|p| p != "100") {
            // RFC 9989 dropped `pct`, but the BIMI draft still goes by it.
            Some(Gap::Partial)
        } else {
            None
        }
    }
}

/// `evidence` may be empty: the record names no certificate.
fn check(
    places: &[String],
    logo: &str,
    evidence: &str,
    now: Time,
    tools: &dyn Tools,
) -> (Logo, Evidence) {
    let mut wanted = vec![logo];
    wanted.extend((!evidence.is_empty()).then_some(evidence));
    let mut files = each(&wanted, |url| tools.fetch(url)).into_iter();
    let (svg, logo) = match files.next().unwrap() {
        Ok(data) => {
            let svg = plain(&data, tools).map(Cow::into_owned);
            let logo = BrandLogo::new(svg.as_deref().unwrap_or_default());
            (svg, Logo::Read(logo))
        }
        Err(failed) => (None, Logo::Failed { failed }),
    };
    let evidence = match files.next() {
        None => Evidence::None,
        Some(Err(failed)) => Evidence::Failed { failed },
        Some(Ok(file)) => judge(&file, places, svg.as_deref(), now, tools),
    };
    (logo, evidence)
}

/// Logos may come gzipped.
fn plain<'a>(data: &'a [u8], tools: &dyn Tools) -> Option<Cow<'a, [u8]>> {
    if data.starts_with(&[0x1F, 0x8B]) {
        tools.unzip(data).map(Cow::Owned)
    } else {
        Some(Cow::Borrowed(data))
    }
}

fn judge(
    file: &[u8],
    places: &[String],
    svg: Option<&[u8]>,
    now: Time,
    tools: &dyn Tools,
) -> Evidence {
    let chain: Vec<MarkCertificate> = pem(&String::from_utf8_lossy(file))
        .iter()
        .take(LONGEST_CHAIN)
        .filter_map(|der| MarkCertificate::new(der))
        .collect();
    // An issuer's certificate is marked for logos too, but has none in it.
    let Some(own) = chain.iter().find(|c| c.logo.is_some()).or(chain.first()) else {
        return Evidence::Failed {
            failed: Failure::Invalid,
        };
    };
    let mut ders = vec![&own.der[..]];
    ders.extend(chain.iter().map(|c| &c.der[..]).filter(|d| *d != own.der));
    // At a time it was valid, so that an expired one isn't called untrusted too.
    let trusted = tools.holds(&ders, now.max(own.starts).min(own.expires));
    // Only a certificate that holds gets to send the program to further addresses.
    let revocation = if trusted {
        revocation(own, &chain, now, tools)
    } else {
        Revocation::Unknown
    };
    let vouched = own.logo.as_deref().and_then(|l| plain(l, tools));
    let faults = [
        (Fault::Revoked, revocation == Revocation::Revoked),
        (Fault::Expired, now > own.expires),
        (Fault::NotYetValid, now < own.starts),
        (Fault::Untrusted, !trusted),
        (Fault::NotForMarks, !own.for_marks),
        (Fault::WrongDomain, !own.covers(places, SELECTOR)),
        (Fault::NoLogo, vouched.is_none()),
        (
            Fault::BadLogo,
            (vouched.as_deref()).is_some_and(|v| BrandLogo::new(v).fault().is_some()),
        ),
        (
            Fault::OtherLogo,
            svg.is_some_and(|s| vouched.as_deref().is_some_and(|v| s != v)),
        ),
        (Fault::Unlogged, !own.logged),
    ];
    Evidence::Read {
        certificate: Box::new(own.clone()),
        faults: faults
            .into_iter()
            .filter_map(|(f, is)| is.then_some(f))
            .collect(),
        revocation,
    }
}

/// A real one has three; a file could hold thousands.
const LONGEST_CHAIN: usize = 10;

/// Of the certificate and those above it, up to the root, which nobody can revoke.
fn revocation(
    own: &MarkCertificate,
    chain: &[MarkCertificate],
    now: Time,
    tools: &dyn Tools,
) -> Revocation {
    let roots: Vec<_> = ROOTS
        .iter()
        .filter_map(|r| MarkCertificate::new(r))
        .collect();
    let (mut path, mut next) = (vec![], own);
    while path.len() < 4 && next.subject_name != next.issuer_name {
        let mut issuers = chain.iter().chain(&roots);
        let Some(issuer) = issuers.find(|i| i.subject_name == next.issuer_name) else {
            return Revocation::Unknown;
        };
        path.push((next, issuer));
        next = issuer;
    }
    let each = each(&path, |(c, issuer)| revoked(c, issuer, now, tools));
    let worst = [Revocation::Revoked, Revocation::Unknown];
    (worst.into_iter().find(|w| each.contains(w))).unwrap_or(Revocation::Clear)
}

fn revoked(
    certificate: &MarkCertificate,
    issuer: &MarkCertificate,
    now: Time,
    tools: &dyn Tools,
) -> Revocation {
    for address in certificate.revocation_lists.iter().take(2) {
        let Some(data) = tools.revocation_list(address) else {
            continue;
        };
        if let Some(list) = RevocationList::new(&data)
            && list.issuer_name == issuer.subject_name
            // The list comes over plain HTTP, so its signature is all that vouches for it.
            && tools.signed(&issuer.der, &list.signed)
            && list.next.is_none_or(|n| n > now)
        {
            return if list.contains(&certificate.serial) {
                Revocation::Revoked
            } else {
                Revocation::Clear
            };
        }
    }
    Revocation::Unknown
}

fn blocker(from: &str, gap: Option<Gap>, logo: &Logo, evidence: &Evidence) -> Option<String> {
    let dmarc = gap.map(|g| match g {
        Gap::Missing => "It needs a DMARC record that refuses failing mail",
        Gap::NoAction => "It needs DMARC to refuse failing mail or send it to spam",
        Gap::Subdomains => "DMARC takes no action for subdomains (sp=none)",
        Gap::Partial => "DMARC covers only part of the mail (pct)",
    });
    let certificate = || match evidence {
        Evidence::None => None,
        Evidence::Failed { failed } => Some(format!("The certificate {}", unfetched(failed))),
        Evidence::Read { faults, .. } => faults.first().map(|f| f.explained(from)),
    };
    let picture = || match logo {
        Logo::Failed { failed } => Some(format!("The logo {}", unfetched(failed))),
        Logo::Read(l) => l.fault().map(|p| p.explained()),
    };
    (dmarc.map(str::to_string))
        .or_else(certificate)
        .or_else(picture)
}

/// To follow what was fetched.
pub fn unfetched(why: &Failure) -> String {
    match why {
        Failure::Unreachable => "couldn't be fetched".into(),
        Failure::BadCertificate => "is on a server whose own certificate isn't trusted".into(),
        Failure::Status(code) => {
            format!("couldn't be fetched: the server answered {code}")
        }
        Failure::Invalid => "isn't a file of the right kind".into(),
    }
}

impl Fault {
    pub fn explained(self, domain: &str) -> String {
        match self {
            Fault::Revoked => "The certificate has been revoked",
            Fault::Expired => "The certificate has expired",
            Fault::NotYetValid => "The certificate isn't valid yet",
            Fault::Untrusted => {
                "The certificate isn't signed by a known issuer of logo certificates"
            }
            Fault::NotForMarks => "The certificate isn't one for logos",
            Fault::WrongDomain => return format!("The certificate isn't for {domain}"),
            Fault::NoLogo => "The certificate has no logo in it",
            Fault::BadLogo => "The logo in the certificate isn't in the form inboxes accept",
            Fault::OtherLogo => "The certificate is for a different logo",
            Fault::Unlogged => "The certificate has no proof of being publicly logged",
        }
        .into()
    }
}
