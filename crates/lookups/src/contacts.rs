//! Who to reach about a domain, where its registration says (spec `rules/domain.md`, Contacts).

use crate::{printable, tidy};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Registrant,
    Administrative,
    Technical,
    Billing,
}

/// As whois spells them (ICANN's Registry Agreement, specification 4).
const WHOIS: [(&str, Role); 4] = [
    ("registrant ", Role::Registrant),
    ("admin ", Role::Administrative),
    ("tech ", Role::Technical),
    ("billing ", Role::Billing),
];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Contact {
    pub roles: Vec<Role>,
    pub name: Option<String>,
    /// `None` where it is the name.
    pub organization: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub address: Option<String>,
    /// A web page to write to them on, which some registrars give in place of an email.
    pub form: Option<String>,
}

/// What came of asking for them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Contacts {
    /// Empty where none is public.
    Read(Vec<Contact>),
    /// The registry has none, and the registrar, which would, didn't answer.
    Unanswered,
}

/// A stranger's reply can list thousands.
const MOST: usize = 16;

/// What registries and registrars write in place of a value they hold back.
const REDACTED: [&str; 6] = [
    "redacted",
    "data protected",
    "not disclosed",
    "masking enabled",
    "gdpr masked",
    "non-public data",
];

/// Those in an RDAP domain object (RFC 9083), by their jCards (RFC 7095).
pub fn rdap(json: &Json) -> Vec<Contact> {
    let entities = list(&json["entities"]).filter_map(|e| {
        let roles = list(&e["roles"]).filter_map(|r| Role::deserialize(r).ok());
        Some((roles.collect(), card(&e["vcardArray"][1])?))
    });
    merged(entities)
}

/// The registrar's own record of the domain, in a registry's reply.
pub fn registrar(json: &Json) -> Option<&str> {
    let mut links = list(&json["links"]);
    links.find_map(|l| {
        let fits = l["rel"] == "related" && l["type"] == "application/rdap+json";
        l["href"].as_str().filter(|h| fits && is_web(h))
    })
}

/// Those in a whois reply of ICANN's layout, `Registrant Name:` and so on.
pub fn whois(reply: &str) -> Vec<Contact> {
    let fields: Vec<(String, &str)> = reply
        .lines()
        .filter_map(|line| line.trim().split_once(':'))
        .map(|(key, value)| (key.to_lowercase(), value.trim()))
        .collect();
    merged(WHOIS.into_iter().map(|(prefix, role)| {
        let all = |field: &str| {
            let own = |key: &str| key.strip_prefix(prefix) == Some(field);
            let named = fields.iter().filter(move |(key, _)| own(key));
            named.map(|(_, value)| *value).collect::<Vec<_>>()
        };
        let one = |field: &str| all(field).into_iter().find(|v| !v.is_empty());
        let phone = one("phone").map(|p| phone(p, one("phone ext")));
        let place = ["street", "city", "state/province", "postal code", "country"];
        let email = one("email");
        let contact = Contact {
            name: one("name").and_then(public),
            organization: one("organization").and_then(public),
            email: email.and_then(mailbox),
            phone: phone.as_deref().and_then(public),
            address: address(place.into_iter().flat_map(all)),
            form: email.and_then(form),
            ..Contact::default()
        };
        (vec![role], contact)
    }))
}

/// `[["fn", {}, "text", "Name"], …]`.
fn card(properties: &Json) -> Option<Contact> {
    let all = |name: &'static str| list(properties).filter(move |p| p[0] == name);
    let text = |name| all(name).find_map(|p| public(&words(&p[3]).join(", ")));
    let phone = all("tel").find_map(|p| {
        let kind = &p[1]["type"];
        if kind == "fax" || list(kind).any(|k| k == "fax") {
            return None;
        }
        let number = p[3].as_str()?;
        let (number, extension) = match number.strip_prefix("tel:").unwrap_or(number) {
            n if n.contains(";ext=") => n.split_once(";ext=")?,
            n => (n, ""),
        };
        public(&phone(number, Some(extension)))
    });
    let place = all("adr").find_map(|p| {
        let mut parts = words(&p[3]);
        if parts.is_empty() {
            return address(p[1]["label"].as_str()?.lines());
        }
        // The last is the country's name, which many leave out for its code (RFC 8605).
        if p[3][6].as_str().is_none_or(|c| c.trim().is_empty()) {
            parts.extend(p[1]["cc"].as_str());
        }
        address(parts.into_iter())
    });
    Some(Contact {
        name: text("fn"),
        organization: text("org"),
        email: all("email").find_map(|p| mailbox(p[3].as_str()?)),
        phone,
        address: place,
        form: all("contact-uri").find_map(|p| form(p[3].as_str()?)),
        ..Contact::default()
    })
}

/// One contact for each set of details, with all its roles, the registrant first.
fn merged(found: impl Iterator<Item = (Vec<Role>, Contact)>) -> Vec<Contact> {
    let mut out: Vec<Contact> = vec![];
    for (roles, mut contact) in found {
        if contact.organization == contact.name {
            contact.organization = None;
        }
        if roles.is_empty() || contact == Contact::default() {
            continue;
        }
        let same = out.iter().position(|c| {
            let roles = c.roles.clone();
            *c == Contact {
                roles,
                ..contact.clone()
            }
        });
        let at = match same {
            Some(at) => at,
            None if out.len() == MOST => continue,
            None => {
                out.push(contact);
                out.len() - 1
            }
        };
        out[at].roles.extend(roles);
        out[at].roles.sort();
        out[at].roles.dedup();
    }
    out.sort_by_key(|c| c.roles[0]);
    out
}

fn list(json: &Json) -> impl Iterator<Item = &Json> {
    json.as_array().into_iter().flatten()
}

/// The texts in a value, which can be one or a list, with lists of their own (RFC 7095 section
/// 3.3.1.3). Empty ones are left out.
fn words(value: &Json) -> Vec<&str> {
    let one = |v: &Json| {
        v.as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some()
    };
    let inner = list(value).flat_map(|v| std::iter::once(v).chain(list(v)));
    let all = std::iter::once(value).chain(inner).filter(|v| one(v));
    all.filter_map(Json::as_str).collect()
}

fn is_redacted(text: &str) -> bool {
    let text = text.to_lowercase();
    REDACTED.iter().any(|r| text.contains(r))
}

fn public(text: &str) -> Option<String> {
    let text = tidy(text);
    (!text.is_empty() && !is_redacted(&text)).then_some(text)
}

fn address<'a>(parts: impl Iterator<Item = &'a str>) -> Option<String> {
    let parts: Vec<String> = parts.flat_map(str::lines).filter_map(public).collect();
    (!parts.is_empty()).then(|| printable(&parts.join(", "), 300, 1))
}

fn phone(number: &str, extension: Option<&str>) -> String {
    match extension.filter(|e| !e.is_empty()) {
        Some(e) => format!("{number} ext. {e}"),
        None => number.into(),
    }
}

fn mailbox(text: &str) -> Option<String> {
    let text = text.trim();
    let (name, host) = text.rsplit_once('@')?;
    let whole = !name.is_empty() && !host.is_empty() && !text.contains(char::is_whitespace);
    (whole && text.len() <= 254 && !is_web(text) && !is_redacted(text))
        .then(|| printable(text, 254, 1))
}

/// Whole or not at all, since a page's address that was cut leads nowhere.
fn form(text: &str) -> Option<String> {
    let text = text.trim();
    let whole = text.len() <= 1000 && text.bytes().all(|b| b.is_ascii_graphic());
    (whole && is_web(text) && !is_redacted(text)).then(|| text.into())
}

fn is_web(text: &str) -> bool {
    text.starts_with("https://")
}
