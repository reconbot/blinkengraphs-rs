//! Who registered a domain, and who holds an address: RDAP, and whois where a registry has none.

use crate::{ms, tcp, web::Get};
use lookups::{
    Checks,
    contacts::{self, Contacts},
    registration::{NetworkOwner, OwnerReading, Reading, Registration, Registries},
    whois,
};
use serde_json::Value as Json;
use std::{
    io::{Read, Write},
    time::Instant,
};

/// The status, and what a registry said.
fn get(url: &str) -> Option<(u16, Json)> {
    let get = Get {
        redirects: 5,
        ..Get::default()
    };
    let (reply, _) = get.get(url).ok().filter(|(r, _)| !r.is_cut)?;
    let json = serde_json::from_slice(&reply.body).unwrap_or_default();
    Some((reply.status, json))
}

/// One of IANA's lists: `dns`, `ipv4` or `ipv6`.
fn registries(list: &str) -> Option<Registries> {
    let (_, json) = get(&format!("https://data.iana.org/rdap/{list}.json"))?;
    Registries::read(&json)
}

/// Who holds a public address.
pub fn owner(address: &str) -> OwnerReading {
    let list = if address.contains(':') {
        "ipv6"
    } else {
        "ipv4"
    };
    let Some(list) = registries(list) else {
        return OwnerReading::Unanswered;
    };
    let Some(url) = list.address(address) else {
        return OwnerReading::Unlisted;
    };
    match get(&url) {
        Some((404, _)) => OwnerReading::Unlisted,
        Some((200, json)) => {
            NetworkOwner::rdap(&json).map_or(OwnerReading::Unanswered, OwnerReading::Found)
        }
        _ => OwnerReading::Unanswered,
    }
}

/// A zone can sit below the name that was registered, so a name the registry doesn't know is
/// tried without its first label. The contacts are `None` where there is no registration to have
/// them.
pub fn registration(zone: &str) -> (Reading, Option<Contacts>) {
    let Some(list) = registries("dns") else {
        return (Reading::Unanswered, None);
    };
    for name in registrable(zone) {
        let Some(url) = list.domain(name) else {
            return by_whois(name);
        };
        match get(&url) {
            Some((200, json)) => {
                return match Registration::rdap(&json) {
                    Some(found) => (Reading::Found(found), Some(by_rdap(&json))),
                    None => (Reading::Unanswered, None),
                };
            }
            Some((404, _)) => {}
            _ => return (Reading::Unanswered, None),
        }
    }
    (Reading::Missing, None)
}

/// The registries of .com and .net hold no contacts, and name the registrar that does.
fn by_rdap(json: &Json) -> Contacts {
    let own = contacts::rdap(json);
    match contacts::registrar(json) {
        Some(url) if own.is_empty() => match get(url) {
            Some((200, json)) if json.is_object() => Contacts::Read(contacts::rdap(&json)),
            _ => Contacts::Unanswered,
        },
        _ => Contacts::Read(own),
    }
}

/// A name and each above it, down to two labels.
fn registrable(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |n| Some(n.split_once('.')?.1)).filter(|n| n.contains('.'))
}

fn by_whois(name: &str) -> (Reading, Option<Contacts>) {
    let Some((_, tld)) = name.rsplit_once('.') else {
        return (Reading::Missing, None);
    };
    // IANA is asked about the TLD alone, never the domain.
    let server = match ask(tld, "whois.iana.org").map(|reply| whois::Server::read(&reply)) {
        Some(whois::Server::At { host }) => host,
        Some(whois::Server::None) => return (Reading::NotOffered, None),
        Some(whois::Server::Unanswered) | None => return (Reading::Unanswered, None),
    };
    for name in registrable(name) {
        let Some(reply) = ask(name, &server) else {
            return (Reading::Unanswered, None);
        };
        match whois::read(&reply, name) {
            Reading::Missing => {}
            Reading::Found(found) => {
                let contacts = Contacts::Read(contacts::whois(&reply));
                return (Reading::Found(found), Some(contacts));
            }
            reading => return (reading, None),
        }
    }
    (Reading::Missing, None)
}

fn ask(name: &str, server: &str) -> Option<String> {
    let query = whois::query(name, server)?;
    let ends = Instant::now() + ms(Checks::get().timeouts_ms.whois);
    let mut line = tcp::connect(server, whois::PORT, ends).ok()?;
    line.write_all(query.as_bytes()).ok()?;
    let mut reply = vec![];
    // The server closes the connection after its answer (RFC 3912). One that doesn't has still
    // said something.
    let limit = Checks::get().limits.whois_bytes as u64;
    let _ = line.take(limit).read_to_end(&mut reply);
    (!reply.is_empty()).then(|| String::from_utf8_lossy(&reply).into_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_names_a_registry_may_know() {
        let names: Vec<_> = super::registrable("www.shop.co.uk").collect();
        assert_eq!(names, ["www.shop.co.uk", "shop.co.uk", "co.uk"]);
    }
}
