//! The spec's `vectors/lookups/` against the `lookups` crate. What a reader serializes to is what
//! its vector expects.

use lookups::*;
use serde_json::{Map, Value as Json, json};
use std::collections::HashMap;
use std::net::IpAddr;

fn load(name: &str) -> Json {
    let path = format!(
        "{}/../../spec/vectors/lookups/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap()
}

#[test]
fn certificate_names() {
    searches("certificate-names");
    searches("certificate-names-seen");
}

fn searches(folder: &str) {
    let vectors = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors");
    let folder = format!("{vectors}/{folder}/");
    let fetch = |path: &str, range: Option<std::ops::Range<u64>>| {
        let file = std::fs::read(format!("{folder}{path}")).unwrap();
        let Some(range) = range else {
            return Some(file);
        };
        let end = file.len().min(range.end as usize);
        Some(file[end.min(range.start as usize)..end].to_vec())
    };
    let file: Json = serde_json::from_slice(&fetch("search.json", None).unwrap()).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let blocks = c["blocks"].as_u64().unwrap() as usize;
        let found = names::search(s(c, "domain"), blocks, &fetch).unwrap();
        let day = |days: &Json| json!(Day::of(days.as_i64().unwrap() * 86_400));
        let named = |n: &Json| {
            let mut n = n.clone();
            for date in ["created", "expires"] {
                n[date] = day(&n[date]);
            }
            n
        };
        let (names, expected) = (json!(found.names), &c["expected"]);
        assert_eq!(json!(found.more), expected["more"], "{}", c["name"]);
        if let Some(all) = expected["names"].as_array() {
            assert_eq!(
                names,
                all.iter().map(named).collect::<Json>(),
                "{}",
                c["name"]
            );
        } else {
            assert_eq!(json!(found.names.len()), expected["count"], "{}", c["name"]);
            assert_eq!(names[0], named(&expected["first"]), "{}", c["name"]);
            assert_eq!(
                json!(found.names.last()),
                named(&expected["last"]),
                "{}",
                c["name"]
            );
        }
    }
    for bad in ["", "com", "a..com", "a b.com", "*.*.com"] {
        assert_eq!(names::search(bad, 1, &fetch), None, "{bad}");
    }
}

/// Every case of a file's list gives what it expects.
fn list(name: &str, list: &str, f: impl Fn(&Json) -> Json) {
    let file = load(name);
    let cases = file[list].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        assert_eq!(f(c), c["expected"], "{name} {list}: {}", c["name"]);
    }
}

fn cases(name: &str, f: impl Fn(&Json) -> Json) {
    list(name, "cases", f);
}

fn s<'a>(c: &'a Json, key: &str) -> &'a str {
    c[key].as_str().unwrap_or_else(|| panic!("{key} of {c}"))
}

fn strings(v: &Json) -> Vec<String> {
    serde_json::from_value(v.clone()).unwrap()
}

fn kind(name: &str) -> RecordType {
    let found = RecordType::ALL.into_iter().find(|t| json!(t) == name);
    found.unwrap_or_else(|| panic!("record type {name}"))
}

fn record(name: &str, kind: RecordType, text: &str, ttl: u32) -> Record {
    let w: Vec<&str> = text.split(' ').collect();
    let host = |h: &str| if h == "." { "".into() } else { h.to_string() };
    let value = match kind {
        RecordType::A | RecordType::Aaaa => Value::Address(text.into()),
        RecordType::Ns | RecordType::Cname | RecordType::Ptr => Value::Host(text.into()),
        RecordType::Mx => Value::Mail {
            preference: w[0].parse().unwrap(),
            host: host(w[1]),
        },
        RecordType::Srv => Value::Service {
            priority: w[0].parse().unwrap(),
            port: w[1].parse().unwrap(),
            host: host(w[2]),
        },
        RecordType::Soa => Value::Authority {
            primary: w[0].into(),
            serial: w[1].parse().unwrap(),
        },
        RecordType::Dnskey => Value::Key,
        _ => Value::Text(text.into()),
    };
    Record {
        name: name.into(),
        kind,
        ttl,
        value,
    }
}

/// `dns` and `silent`.
fn asker(c: &Json) -> impl Fn(&str, RecordType) -> Answer + Sync {
    let mut table: HashMap<(String, RecordType), Answer> = HashMap::new();
    for (name, kinds) in c["dns"].as_object().unwrap() {
        for (k, values) in kinds.as_object().unwrap() {
            let k = kind(k);
            let records: Vec<Record> = values
                .as_array()
                .unwrap()
                .iter()
                .map(|v| match v.as_str() {
                    Some(text) => record(name, k, text, 60),
                    None => record(s(v, "name"), k, s(v, "value"), 60),
                })
                .collect();
            let answer = if records.is_empty() {
                Answer::None
            } else {
                Answer::Records(records)
            };
            table.insert((name.clone(), k), answer);
        }
    }
    let silent = c["silent"]
        .as_array()
        .map_or(vec![], |_| strings(&c["silent"]));
    move |name, k| {
        if silent.iter().any(|n| n == name) {
            return Answer::Failed;
        }
        let answer = table.get(&(name.to_string(), k)).cloned();
        answer.unwrap_or(Answer::None)
    }
}

/// A reply as a server would send it, so the message reader is tested too.
fn reply(q: &Question, j: &Json) -> Option<Reply> {
    let j = j.as_object()?;
    let flag = |k: &str| j[k].as_bool().unwrap();
    let records = j["records"].as_array().unwrap();
    let mut m = q.message(7).unwrap();
    m[2] = 0x80 | if flag("authoritative") { 4 } else { 0 };
    m[3] = if flag("authentic") { 0x20 } else { 0 } | j["code"].as_u64().unwrap() as u8;
    m[7] = records.len() as u8;
    for r in records {
        let (kind, text) = (kind(s(r, "type")), s(r, "value"));
        let data = match kind {
            RecordType::A | RecordType::Aaaa => match text.parse().unwrap() {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            },
            _ => [&[text.len() as u8], text.as_bytes()].concat(),
        };
        m.extend([0xC0, 12, 0, kind as u8, 0, 1, 0, 0, 0]);
        m.extend([r["ttl"].as_u64().unwrap() as u8, 0, data.len() as u8]);
        m.extend(data);
    }
    Some(Reply::read(&m, 7).unwrap())
}

#[test]
fn text_and_names() {
    cases("text", |c| match s(c, "fit") {
        "line" => json!(tidy(s(c, "text"))),
        _ => {
            let n = |k: &str| c[k].as_u64().unwrap() as usize;
            json!(printable(s(c, "text"), n("limit"), n("lines")))
        }
    });
    cases("zone", |c| json!(Zone::find(s(c, "host"), &asker(c))));
    cases("whole-texts", |c| {
        let records = |v: &Json| -> Option<Vec<Record>> {
            let texts = v.as_array()?.iter();
            Some(
                texts
                    .map(|t| record("a.test", RecordType::Txt, t.as_str().unwrap(), 60))
                    .collect(),
            )
        };
        let system = match records(&c["system"]) {
            None => Answer::Failed,
            Some(r) if r.is_empty() => Answer::None,
            Some(r) => Answer::Records(r),
        };
        let a = dns::whole::choose(system, records(&c["servers"]));
        if a.failed() {
            Json::Null
        } else {
            json!(a.texts())
        }
    });
}

#[test]
fn spf_records() {
    cases("spf", |c| json!(spf::Spf::read(s(c, "domain"), &asker(c))));
    cases("spf-terms", |c| {
        json!(term::Term::read(s(c, "term")).is_some())
    });
    cases("spf-senders", |c| {
        json!(senders::Senders::read(
            s(c, "domain"),
            s(c, "record"),
            &asker(c)
        ))
    });
}

/// The RFC's own suite, read without a sender (spec `rules/email.md`, SPF).
#[test]
fn spf_standard() {
    use spf::{Problem, Spf};
    let mut checked = 0;
    for scenario in load("rfc7208/tests")["scenarios"].as_array().unwrap() {
        let zones = scenario["zones"].as_object().unwrap();
        let ask = |asked: &str, kind: RecordType| {
            let mut name = asked.to_lowercase();
            let zone = |name: &str| -> Vec<Vec<String>> {
                let zone = zones.get(name).cloned().unwrap_or(json!([]));
                serde_json::from_value(zone).unwrap()
            };
            // As a resolver would.
            if let Some(alias) = zone(&name).iter().find(|r| r[0] == "CNAME") {
                name = alias[1].clone();
            }
            let mut found = vec![];
            for r in zone(&name) {
                let value = match (r[0].as_str(), kind) {
                    ("TIMEOUT", _) if found.is_empty() => return Answer::Failed,
                    ("TIMEOUT", _) => break,
                    ("TXT", RecordType::Txt) => Value::Text(r[1].clone()),
                    ("A", RecordType::A) | ("AAAA", RecordType::Aaaa) => {
                        Value::Address(r[1].clone())
                    }
                    ("MX", RecordType::Mx) => Value::Mail {
                        preference: 0,
                        host: r[1].clone(),
                    },
                    _ => continue,
                };
                found.push(Record {
                    name: name.clone(),
                    kind,
                    ttl: 1,
                    value,
                });
            }
            if found.is_empty() {
                Answer::None
            } else {
                Answer::Records(found)
            }
        };
        for test in scenario["tests"].as_array().unwrap() {
            let name = s(test, "name");
            // The sender matches ip4 before the eleventh lookup; one that didn't would get
            // permerror.
            if name == "include-at-limit" {
                continue;
            }
            let spf = Spf::read(s(test, "domain"), &ask);
            let unanswered = |s: &Spf| {
                let mut all = s.problems.iter();
                all.any(|p| matches!(p, Problem::Unanswered { .. }))
            };
            let got = match &spf {
                None => "temperror",
                Some(s) if s.is_broken() => "permerror",
                Some(s) if unanswered(s) => "temperror",
                Some(s) if s.record.is_none() => "none",
                Some(_) => "works",
            };
            let works = ["pass", "fail", "softfail", "neutral"];
            let agrees = strings(&test["results"])
                .iter()
                .any(|r| r == got || got == "works" && works.contains(&r.as_str()));
            assert!(agrees, "{name}: {got}, {spf:?}");
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");
}

#[test]
fn dmarc_and_dkim() {
    cases("dmarc", |c| json!(dmarc::read(s(c, "domain"), &asker(c))));
    list("dmarc", "walks", |c| {
        json!(dmarc::tree_walk(s(c, "domain")))
    });
    cases("dkim", |c| {
        let selectors = strings(&c["selectors"]);
        json!(dkim::find(s(c, "domain"), &selectors, "zz", &asker(c)))
    });
    list("dkim", "selectors", |c| {
        json!(dkim::is_selector(s(c, "text")))
    });
}

/// Why a file couldn't be fetched, where a case says so.
fn failure(file: &Json) -> Option<policy::Failure> {
    match (file["status"].as_u64(), file["failed"].as_str()) {
        (Some(n), _) => Some(policy::Failure::Status(n as u16)),
        (_, Some("bad-certificate")) => Some(policy::Failure::BadCertificate),
        (_, Some(_)) => Some(policy::Failure::Unreachable),
        _ => None,
    }
}

#[test]
fn policies() {
    cases("mta-sts", |c| {
        let f = &c["file"];
        let file = failure(f).map_or_else(|| Ok(s(f, "text").to_string()), Err);
        let mail = strings(&c["mail"]);
        json!(policy::read(s(c, "domain"), &mail, &asker(c), |_| file))
    });
    cases("tls-reports", |c| {
        json!(policy::TlsReports::read(s(c, "domain"), &asker(c)))
    });
}

#[test]
fn mail_servers() {
    use mail::{Reach, Route, ServerReading, SmtpReply};
    cases("mail-route", |c| {
        json!(Route::read(s(c, "domain"), &asker(c)))
    });
    cases("mail-reach", |c| {
        let readings: Vec<ServerReading> = strings(&c["readings"])
            .iter()
            .map(|r| match r.as_str() {
                "greeted" => ServerReading::Greeted { encrypts: true },
                "turned-away" => ServerReading::TurnedAway,
                "refused" => ServerReading::Refused,
                "silent" => ServerReading::Silent,
                "no-address" => ServerReading::NoAddress,
                other => panic!("{other}"),
            })
            .collect();
        json!(Reach::judge(&readings, c["control"].as_bool().unwrap()))
    });
    cases("smtp-reply", |c| {
        SmtpReply::read(s(c, "text")).map_or(
            Json::Null,
            |r| json!({"code": r.code, "starttls": r.offers_starttls()}),
        )
    });
}

fn sending_reading(outcome: &str, server: sending::Server) -> sending::Reading {
    use sending::Reading;
    match outcome {
        "secure" => Reading::Secure { server },
        "bad-certificate" => Reading::BadCertificate { server },
        "no-tls" => Reading::NoTls { server },
        "silent" => Reading::Silent { server },
        _ => panic!("{outcome}"),
    }
}

#[test]
fn sending_servers() {
    use sending::{Reading, Server};
    cases("sending-servers", |c| {
        let (domain, ask) = (s(c, "domain"), asker(c));
        json!(sending::candidates(
            domain,
            &mail::Route::read(domain, &ask),
            &ask
        ))
    });
    cases("sending-reading", |c| {
        let server = |v: &Json| -> Server { serde_json::from_value(v["server"].clone()).unwrap() };
        let tried = c["tried"].as_array().unwrap();
        let candidates: Vec<Server> = tried.iter().map(server).collect();
        json!(Reading::first_of(&candidates, |a| {
            let t = tried.iter().find(|t| server(t) == *a).unwrap();
            let server = a.clone();
            sending_reading(s(t, "outcome"), server)
        }))
    });
}

#[test]
fn name_servers() {
    use resolvers::{Dnssec, Forward, RegistryMismatch, Spread};
    cases("registry-mismatch", |c| {
        json!(RegistryMismatch::find(
            &strings(&c["registry"]),
            &strings(&c["domain"])
        ))
    });
    cases("forward", |c| {
        let records: Vec<Record> = c["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let ttl = r["ttl"].as_u64().unwrap() as u32;
                record(s(r, "name"), kind(s(r, "type")), s(r, "value"), ttl)
            })
            .collect();
        json!(Forward::new(s(c, "host"), &records))
    });
    let empty = Map::new();
    let from = |c: &Json, server: &str| -> Map<String, Json> {
        c["replies"][server].as_object().unwrap_or(&empty).clone()
    };
    cases("spread", |c| {
        let exchange = |server: &str, q: &Question| {
            let kind = json!(q.kind);
            reply(q, from(c, server).get(kind.as_str().unwrap())?)
        };
        json!(Spread::read(
            s(c, "host"),
            &strings(&c["servers"]),
            &exchange
        ))
    });
    cases("dnssec", |c| {
        let exchange = |server: &str, q: &Question| {
            let key = match (q.kind, q.unchecked) {
                (RecordType::Dnskey, _) => "dnskey",
                (_, true) => "soa_unchecked",
                _ => "soa",
            };
            reply(q, from(c, server).get(key)?)
        };
        json!(Dnssec::read(s(c, "zone"), &exchange))
    });
}

fn date(v: &Json) -> Option<Day> {
    v.as_str().map(|t| Day::read(t).unwrap())
}

fn certificate(c: &Json) -> certificate::Reading {
    let v = &c["certificate"];
    if v.is_null() {
        return certificate::Reading::None;
    }
    certificate::Reading::Found(certificate::Certificate {
        subject: s(v, "subject").into(),
        issuer: v["issuer"].as_str().map(str::to_string),
        starts: date(&v["starts"]).unwrap().time(),
        expires: date(&v["expires"]).unwrap().time(),
        trusted: v["trusted"].as_bool().unwrap(),
        named: v["named"].as_bool().unwrap(),
    })
}

#[test]
fn registration() {
    use registration::{NetworkOwner, Registration, Registries, provider};
    cases("registry-server", |c| {
        let list = Registries::read(&c["list"]).unwrap();
        let ask = |a: &String| match s(c, "kind") {
            "domain" => list.domain(a),
            "ip" => list.address(a),
            _ => list.number(a),
        };
        json!(strings(&c["ask"]).iter().map(ask).collect::<Vec<_>>())
    });
    cases("registration-rdap", |c| {
        json!(Registration::rdap(&c["rdap"]))
    });
    cases("network-owner", |c| json!(NetworkOwner::rdap(&c["rdap"])));
    cases("internet-provider", |c| {
        let known = provider::known(s(c, "asn")).map(str::to_string);
        json!(known.or_else(|| provider::name(&c["rdap"])))
    });
    cases("registration-whois", |c| {
        json!(whois::read(s(c, "reply"), s(c, "domain")))
    });
    list("registration-contacts", "rdap", |c| {
        json!(contacts::rdap(&c["rdap"]))
    });
    list("registration-contacts", "registrar", |c| {
        json!(contacts::registrar(&c["rdap"]))
    });
    list("registration-contacts", "whois", |c| {
        json!(contacts::whois(s(c, "reply")))
    });
    list("registration-whois", "dates", |c| {
        json!(whois::date(s(c, "text")))
    });
    list("registration-whois", "servers", |c| {
        json!(whois::Server::read(s(c, "reply")))
    });
    list("registration-whois", "queries", |c| {
        json!(whois::query(s(c, "domain"), s(c, "server")))
    });
}

#[test]
fn who_runs_it() {
    use companies::{MailHost, WebHost};
    cases("web-host", |c| {
        let headers = serde_json::from_value(c["headers"].clone()).unwrap();
        json!(WebHost::new(
            &strings(&c["chain"]),
            &headers,
            c["owner"].as_str()
        ))
    });
    cases("dns-host", |c| {
        json!(companies::dns_host(&strings(&c["servers"]), s(c, "zone")))
    });
    cases("mail-host", |c| {
        json!(MailHost::new(
            &strings(&c["servers"]),
            s(c, "zone"),
            c["spf"].as_str(),
            c["autodiscover"].as_str()
        ))
    });
    cases("verified", |c| {
        json!(companies::verified(&strings(&c["texts"])))
    });
}

#[test]
fn certificates_and_headlines() {
    use registration::{NetworkOwner, OwnerReading, Reading, Registration};
    use resolvers::{Dnssec, NameServer};
    let now = |c: &Json| date(&c["today"]).unwrap().time();
    cases("certificate", |c| {
        let certificate::Reading::Found(x) = certificate(c) else {
            panic!("no certificate")
        };
        json!({"fault": x.fault(now(c)), "ends_soon": x.ends_soon(now(c))})
    });
    cases("domain-headline", |c| {
        let r = &c["registration"];
        let registration = match s(r, "reading") {
            "found" => Reading::Found(Registration {
                expires: date(&r["expires"]),
                name_servers: r["name_servers"]
                    .as_array()
                    .map_or(vec![], |_| strings(&r["name_servers"])),
                ..Default::default()
            }),
            _ => Reading::NotOffered,
        };
        let server = |v: &Json| {
            let outcome = match s(v, "outcome") {
                "answered" => NameServer::Answered,
                _ => NameServer::Silent,
            };
            (s(v, "host").to_string(), outcome)
        };
        let servers: Vec<_> = c["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(server)
            .collect();
        let domain = headline::Domain {
            zone: s(c, "zone"),
            host: s(c, "host"),
            registration: &registration,
            servers: &servers,
            certificate: &certificate(c),
            dnssec: match s(c, "dnssec") {
                "signed" => Dnssec::Signed,
                "unsigned" => Dnssec::Unsigned,
                "incomplete" => Dnssec::Incomplete,
                "broken" => Dnssec::Broken,
                other => panic!("{other}"),
            },
        };
        json!(domain.headline(now(c)))
    });
    cases("address-headline", |c| {
        let owner = match s(&c["owner"], "reading") {
            "found" => OwnerReading::Found(
                NetworkOwner::rdap(&json!({
                    "objectClassName": "ip network", "name": c["owner"]["name"],
                    "startAddress": "192.0.2.0", "endAddress": "192.0.2.255",
                }))
                .unwrap(),
            ),
            "unlisted" => OwnerReading::Unlisted,
            _ => OwnerReading::Unanswered,
        };
        let certificate = certificate(c);
        json!(headline::address(
            s(c, "address"),
            &owner,
            &certificate,
            now(c)
        ))
    });
}

fn bytes(c: &Json) -> Vec<u8> {
    let Some(hex) = c["hex"].as_str() else {
        return s(c, "text").as_bytes().to_vec();
    };
    let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(byte).collect()
}

fn port(c: &Json) -> service::Port {
    let port = c["port"].as_u64().unwrap() as u16;
    let mut ports = service::Port::list(Some(port)).into_iter();
    ports.find(|p| p.port == port).unwrap()
}

#[test]
fn services() {
    use service::{Port, Service};
    use sweep::{PortReading, Sweep};
    cases("services", |c| json!(Service::read(&port(c), &bytes(c))));
    list("services", "wants_tls", |c| {
        json!(service::wants_tls(&bytes(c)))
    });
    list("services", "openings", |c| {
        let opening = port(c).opening(s(c, "host"));
        json!(opening.map(|b| String::from_utf8(b).unwrap()))
    });
    list("services", "lists", |c| {
        let typed = c["typed"].as_u64().map(|p| p as u16);
        json!(Port::list(typed).iter().map(|p| p.port).collect::<Vec<_>>())
    });
    cases("service-sweep", |c| {
        let read = |r: &Json| match r.as_str() {
            None => PortReading::Open(Service::read(&port(r), &bytes(r))),
            Some("closed") => PortReading::Closed,
            Some("silent") => PortReading::Silent,
            Some("denied") => PortReading::Denied,
            Some("no-address") => PortReading::NoAddress,
            Some(other) => panic!("{other}"),
        };
        let readings = c["readings"].as_array().unwrap().iter();
        let sweep = Sweep {
            readings: (1..).zip(readings).map(|(i, r)| (i, read(r))).collect(),
            total: c["total"].as_u64().unwrap() as usize,
        };
        let ios = "Allow it in Settings, Privacy & Security, Local Network.";
        json!(sweep.headline("example.com", ios))
    });
}

/// Recog's own examples, through this engine.
#[test]
fn recog_names_its_own_examples() {
    use recog::{Family, Match};
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/lookups/recog/examples.json"
    );
    let all: HashMap<Family, Vec<Json>> =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(all.len(), 11);
    for (family, examples) in all {
        for e in examples {
            let found = Match::find(family, s(&e, "text"))
                .unwrap_or_else(|| panic!("{family:?} {}: {}", e["index"], e["text"]));
            // An earlier, broader pattern may take an example; its values count only from its own.
            if e["index"] != found.index {
                continue;
            }
            for (name, value) in e["expected"].as_object().unwrap() {
                let got = found.values.get(name).map(String::as_str);
                assert_eq!(got, value.as_str(), "{family:?} {name}: {}", e["text"]);
            }
        }
    }
}

#[test]
fn web_replies() {
    use web::WebReply;
    cases("web-reply", |c| {
        let limit = c["limit"].as_u64().unwrap_or(1000) as usize;
        let new = || WebReply::new(limit, c["head"].as_bool().unwrap_or(false));
        let (mut whole, mut slow) = (new(), new());
        let text = s(c, "text").as_bytes();
        let closed = c["closed"].as_bool().unwrap_or(false);
        let read = || {
            whole.append(text)?;
            for b in text {
                slow.append(&[*b])?;
            }
            if closed {
                whole.close()?;
                slow.close()?;
            }
            Ok::<_, web::Malformed>(())
        };
        if { read }().is_err() {
            return Json::Null;
        }
        assert_eq!(whole.body, slow.body);
        json!({
            "status": whole.status, "headers": whole.headers, "cookies": whole.cookies,
            "body": String::from_utf8_lossy(&whole.body), "complete": whole.is_complete,
            "cut": whole.is_cut,
        })
    });
}

fn fixture(name: &str) -> Vec<u8> {
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/lookups/bimi/"
    );
    std::fs::read(format!("{root}{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// What a case's logo, certificate and lists give, and whether the signatures hold.
struct Case<'a>(&'a Json);

impl bimi::Tools for Case<'_> {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, policy::Failure> {
        let certificate = url.ends_with(".pem");
        let file = &self.0[if certificate { "certificate" } else { "logo" }];
        if file.is_null() {
            return Err(policy::Failure::Unreachable);
        }
        match (failure(file), file["file"].as_str()) {
            (Some(why), _) => Err(why),
            (_, Some(name)) => Ok(fixture(name)),
            _ => Ok(s(file, "text").into()),
        }
    }

    fn revocation_list(&self, url: &str) -> Option<Vec<u8>> {
        let name = url.rsplit('/').next().unwrap();
        let served = &self.0["lists"];
        (served.is_null() || strings(served).iter().any(|l| l == name)).then(|| fixture(name))
    }

    fn unzip(&self, data: &[u8]) -> Option<Vec<u8>> {
        (data == fixture("logo.svgz")).then(|| fixture("logo.svg"))
    }

    fn holds(&self, chain: &[&[u8]], _: Time) -> bool {
        self.0["chain_holds"].as_bool().unwrap_or(true) && chain.len() == 3
    }

    fn signed(&self, _: &[u8], _: &Signed) -> bool {
        self.0["lists_signed"].as_bool().unwrap_or(true)
    }
}

fn read_bimi(c: &Json) -> bimi::Reading {
    let (domain, ask) = (s(c, "domain"), asker(c));
    let now = Day::new(2026, 6, 1).unwrap().time();
    bimi::read(domain, &dmarc::read(domain, &ask), now, &ask, &Case(c))
}

#[test]
fn brand_logos() {
    cases("bimi", |c| json!(read_bimi(c)));
    cases("brand-logo", |c| {
        let fill = "a".repeat(c["fill"].as_u64().unwrap_or(0) as usize);
        let svg = s(c, "svg").replace("{}", &fill);
        json!(logo::BrandLogo::new(svg.as_bytes()).problems)
    });
    assert_eq!(mark::ROOTS.len(), 6);
}

#[test]
fn built_with_what() {
    cases("built-with", |c| {
        json!(built_with::read(
            s(c, "html").as_bytes(),
            &serde_json::from_value(c["headers"].clone()).unwrap(),
            &strings(&c["cookies"]),
            s(c, "host"),
        ))
    });
}

#[test]
fn email_headlines() {
    use mail::{Reach, Route};
    cases("email-headline", |c| {
        let (domain, ask) = (s(c, "domain"), asker(c));
        let route = Route::read(domain, &ask);
        let hosts = match &route {
            Route::Servers { servers } => servers.iter().map(|s| s.host.clone()).collect(),
            _ => vec![domain.to_string()],
        };
        let reach = match (&c["reach"], c["reach"].as_u64()) {
            (_, Some(down)) => Some(Reach::Some {
                down: down as usize,
            }),
            (Json::String(all), _) if all == "all" => Some(Reach::All),
            (Json::String(none), _) if none == "none" => Some(Reach::None),
            (Json::String(_), _) => Some(Reach::NetworkBlocks),
            _ => None,
        };
        let sending = match (s(&c["sending"], "outcome"), &c["sending"]["server"]) {
            ("not-found", _) => sending::Reading::NotFound,
            ("none", _) => sending::Reading::None,
            (outcome, server) => {
                sending_reading(outcome, serde_json::from_value(server.clone()).unwrap())
            }
        };
        let file = c["policy_file"].as_str().map(str::to_string);
        json!(
            headline::Email {
                domain,
                route: &route,
                reach,
                sending: &sending,
                spf: spf::Spf::read(domain, &ask).as_ref(),
                dmarc: &dmarc::read(domain, &ask),
                policy: &policy::read(domain, &hosts, &ask, |_| {
                    file.ok_or(policy::Failure::Unreachable)
                }),
                bimi: &read_bimi(c),
            }
            .headline()
        )
    });
}
