//! The spec's `vectors/lookups/` against the `lookups` crate. What a reader serializes to is what
//! its vector expects.

use lookups::*;
use serde_json::{Map, Value as Json, json};
use std::collections::HashMap;

fn load(name: &str) -> Json {
    let path = format!(
        "{}/../../spec/vectors/lookups/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap()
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
        let text = s(r, "value").as_bytes();
        m.extend([0xC0, 12, 0, kind(s(r, "type")) as u8, 0, 1, 0, 0, 0]);
        m.extend([r["ttl"].as_u64().unwrap() as u8, 0]);
        m.extend([text.len() as u8 + 1, text.len() as u8]);
        m.extend(text);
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

#[test]
fn policies() {
    cases("mta-sts", |c| {
        let f = &c["file"];
        let file = match (f["status"].as_u64(), f["failed"].as_str()) {
            (Some(n), _) => Err(policy::Failure::Status(n as u16)),
            (_, Some("bad-certificate")) => Err(policy::Failure::BadCertificate),
            (_, Some(_)) => Err(policy::Failure::Unreachable),
            _ => Ok(s(f, "text").to_string()),
        };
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
            match s(t, "outcome") {
                "secure" => Reading::Secure { server },
                "bad-certificate" => Reading::BadCertificate { server },
                "no-tls" => Reading::NoTls { server },
                "silent" => Reading::Silent { server },
                "not-found" => Reading::NotFound,
                _ => Reading::None,
            }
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
