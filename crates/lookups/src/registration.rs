use crate::{Checks, Day, host_name, printable, tidy};
use serde::Serialize;
use serde_json::Value as Json;
use std::{collections::HashMap, net::IpAddr};

/// Who registered a domain, and until when. The registrant's own details are left out: most are
/// redacted, and the rest are a person's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Registration {
    pub registrar: Option<String>,
    pub registered: Option<Day>,
    pub expires: Option<Day>,
    pub name_servers: Vec<String>,
    /// In RDAP's words, such as `client transfer prohibited`.
    pub status: Vec<String>,
}

/// What came of asking who registered a domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum Reading {
    Found(Registration),
    /// IANA lists neither an RDAP server nor a whois server for the registry.
    NotOffered,
    /// Its whois server answered, but with nothing about the domain: some refuse, and send people
    /// to their website.
    Withheld,
    Missing,
    Unanswered,
}

impl Registration {
    /// An RDAP domain object (RFC 9083).
    pub fn rdap(json: &Json) -> Option<Registration> {
        if json["objectClassName"] != "domain" {
            return None;
        }
        let event = |action: &str| {
            let event = list(&json["events"]).find(|e| e["eventAction"] == action)?;
            Day::read(event["eventDate"].as_str()?)
        };
        let servers = list(&json["nameservers"]).filter_map(|s| s["ldhName"].as_str());
        Some(Registration {
            registrar: entities(json, "registrar")
                .next()
                .and_then(|e| e.name)
                .map(|n| tidy(&n)),
            registered: event("registration"),
            expires: event("expiration"),
            name_servers: name_servers(servers.map(host_name).collect()),
            status: list(&json["status"])
                .filter_map(Json::as_str)
                .take(Checks::get().limits.status)
                .map(tidy)
                .collect(),
        })
    }
}

pub(crate) fn name_servers(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names.truncate(Checks::get().limits.servers);
    names.iter().map(|n| printable(n, 255, 40)).collect()
}

fn list(json: &Json) -> impl Iterator<Item = &Json> {
    json.as_array().into_iter().flatten()
}

#[derive(Default)]
struct Entity {
    name: Option<String>,
    /// `org`, `individual` or `group` (RFC 6350 section 6.1.4).
    kind: Option<String>,
}

/// Those of a role, by their jCard (RFC 7095): `["vcard", [["fn", {}, "text", "Name"], …]]`.
fn entities<'a>(json: &'a Json, role: &'a str) -> impl Iterator<Item = Entity> + 'a {
    list(&json["entities"])
        .filter(move |e| list(&e["roles"]).any(|r| r == role))
        .map(|e| {
            let property = |name: &str| {
                let mut named = list(&e["vcardArray"][1]).filter(|p| p[0] == name);
                named
                    .find_map(|p| p[3].as_str().filter(|v| !v.is_empty()))
                    .map(str::to_string)
            };
            Entity {
                name: property("fn"),
                kind: property("kind"),
            }
        })
}

/// The registrant that is a company. RIPE lists the record's maintainer as a registrant too, and
/// a person isn't named.
fn company(json: &Json) -> Option<String> {
    entities(json, "registrant")
        .find(|e| e.kind.as_deref() == Some("org") && e.name.is_some())?
        .name
}

/// Who an address was handed to, from the regional registry that did (RFC 9083 section 5.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetworkOwner {
    /// What to call it.
    pub name: String,
    /// `None` where the registry names none.
    pub organization: Option<String>,
    /// The network's own short name, such as `CLOUDFLARENET`.
    pub network: Option<String>,
    /// Two letters.
    pub country: Option<String>,
    pub first: String,
    pub last: String,
}

impl NetworkOwner {
    pub fn rdap(json: &Json) -> Option<NetworkOwner> {
        if json["objectClassName"] != "ip network" {
            return None;
        }
        let text = |key: &str| json[key].as_str().map(tidy);
        let (first, last) = (text("startAddress")?, text("endAddress")?);
        let organization = company(json).map(|n| tidy(&n));
        let network = text("name");
        Some(NetworkOwner {
            name: (organization.clone().or(network.clone()))
                .unwrap_or_else(|| format!("{first} to {last}")),
            organization,
            network,
            country: text("country"),
            first,
            last,
        })
    }
}

/// What came of asking whose an address is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reading", rename_all = "kebab-case")]
pub enum OwnerReading {
    Found(NetworkOwner),
    /// Not an address that a registry hands out, as on a private network.
    Unlisted,
    Unanswered,
}

/// What a person calls the company behind a public address, from the AS number its network
/// announces it under.
pub mod provider {
    use super::*;
    use serde::Deserialize;
    use std::sync::LazyLock;

    #[derive(Deserialize)]
    struct Provider {
        name: String,
        asns: Vec<u32>,
    }

    #[derive(Deserialize)]
    struct Table {
        providers: Vec<Provider>,
        company_forms: Vec<String>,
    }

    static TABLE: LazyLock<Table> = LazyLock::new(|| {
        serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../spec/lookups/internet-providers.json"
        )))
        .expect("spec/lookups/internet-providers.json")
    });

    /// The brand on the bill, where the registry has another name. `None` for a network not
    /// listed.
    pub fn known(asn: &str) -> Option<&'static str> {
        let n = number(asn)?;
        let provider = TABLE.providers.iter().find(|p| p.asns.contains(&n))?;
        Some(&provider.name)
    }

    /// The registered name of an AS number, from its registry's RDAP answer (RFC 9083 section
    /// 5.5), without the company form. `None` where the registry names no organization.
    pub fn name(rdap: &Json) -> Option<String> {
        if rdap["objectClassName"] != "autnum" {
            return None;
        }
        let name = tidy(&company(rdap)?);
        let mut words: Vec<&str> = name.split([' ', ',']).filter(|w| !w.is_empty()).collect();
        let is_form = |w: &str| {
            let w = w.to_lowercase().replace('.', "");
            TABLE.company_forms.contains(&w)
        };
        while words.len() > 1 && words.last().is_some_and(|w| is_form(w)) {
            words.pop();
        }
        Some(printable(&words.join(" "), 40, 40))
    }

    pub(super) fn number(asn: &str) -> Option<u32> {
        let digits = asn.strip_prefix("AS").or_else(|| asn.strip_prefix("as"));
        digits.unwrap_or(asn).parse().ok()
    }
}

/// IANA's lists of which registry answers for what (RFC 9224): domains, blocks of addresses or
/// ranges of AS numbers.
pub struct Registries {
    services: Vec<(Vec<String>, String)>,
}

impl Registries {
    pub fn read(json: &Json) -> Option<Registries> {
        let services = json["services"].as_array()?.iter().filter_map(|s| {
            // Plain HTTP could be read and changed on the way.
            let url = list(&s[1])
                .filter_map(Json::as_str)
                .find(|u| u.starts_with("https://"))?;
            let names = list(&s[0]).filter_map(Json::as_str).map(str::to_string);
            Some((names.collect(), url.trim_end_matches('/').to_string()))
        });
        Some(Registries {
            services: services.collect(),
        })
    }

    fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.services
            .iter()
            .flat_map(|(names, url)| names.iter().map(move |n| (n.as_str(), url.as_str())))
    }

    /// Where to ask about a domain. `None` where the registry has none listed, as .edu, .io and
    /// .de don't: those are asked by whois.
    pub fn domain(&self, domain: &str) -> Option<String> {
        let domain = host_name(domain);
        let known: HashMap<String, &str> =
            self.entries().map(|(n, u)| (n.to_lowercase(), u)).collect();
        // The longest suffix wins (RFC 9224 section 4).
        let mut above = domain.match_indices('.').map(|(i, _)| &domain[i + 1..]);
        let url = above.find_map(|suffix| known.get(suffix))?;
        Some(format!("{url}/domain/{}", path(&domain)))
    }

    /// Where to ask about an address. The longest prefix wins.
    pub fn address(&self, address: &str) -> Option<String> {
        let ip: IpAddr = address.parse().ok()?;
        let blocks = self.entries().filter_map(|(block, url)| {
            let (network, length) = block.split_once('/')?;
            let length: u32 = length.parse().ok()?;
            matches(network.parse().ok()?, ip, length).then_some((length, url))
        });
        let (_, url) = blocks.max_by_key(|(length, _)| *length)?;
        Some(format!("{url}/ip/{address}"))
    }

    pub fn number(&self, asn: &str) -> Option<String> {
        let n = provider::number(asn)?;
        let (_, url) = self.entries().find(|(range, _)| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            match (first.parse::<u32>(), last.parse::<u32>()) {
                (Ok(first), Ok(last)) => (first..=last).contains(&n),
                _ => false,
            }
        })?;
        Some(format!("{url}/autnum/{n}"))
    }
}

fn matches(a: IpAddr, b: IpAddr, length: u32) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            length <= 32
                && (a.to_bits() ^ b.to_bits())
                    .checked_shr(32 - length)
                    .unwrap_or(0)
                    == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            length <= 128
                && (a.to_bits() ^ b.to_bits())
                    .checked_shr(128 - length)
                    .unwrap_or(0)
                    == 0
        }
        _ => false,
    }
}

/// A name as one part of a URL's path.
fn path(name: &str) -> String {
    let safe = |c: u8| c.is_ascii_alphanumeric() || b"-._~".contains(&c);
    let one = |c: u8| {
        if safe(c) {
            (c as char).to_string()
        } else {
            format!("%{c:02X}")
        }
    };
    name.bytes().map(one).collect()
}
