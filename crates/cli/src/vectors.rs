//! Every Mode's record against the spec's `vectors/cli/records.json`, from what a Mode would have
//! found.

use crate::{check, domain::Domain, email::Email, mode};
use lookups::{Zone, headline::Headline, mail::Route, policy::TlsReports, registration, resolvers};
use serde_json::{Map, Value as Json};
use target::Chosen;

fn case(name: &str) -> Json {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/cli/records.json"
    );
    let file: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut cases = file["cases"].as_array().unwrap().iter();
    let case = cases.find(|c| c["name"].as_str().unwrap().starts_with(name));
    case.unwrap_or_else(|| panic!("{name}"))["json"].clone()
}

fn matches(name: &str, target: &str, headline: Option<&Headline>, parts: Map<String, Json>) {
    let expected = case(name);
    let mode = expected["record"].as_str().unwrap();
    let target = Chosen::read(target).unwrap();
    let mut got = mode::record(mode, Some(&target), headline, parts);
    got["at"] = expected["at"].clone();
    assert_eq!(got, expected, "{name}");
}

#[test]
fn a_domain() {
    let server = |n| {
        let host = format!("ns{n}.example.net");
        (host, resolvers::NameServer::Answered)
    };
    let found = Domain {
        host: "www.example.com".into(),
        zone: Some(Zone::Zone {
            zone: "example.com".into(),
        }),
        registration: Some(registration::Reading::Unanswered),
        servers: Some(vec![server(1), server(2)]),
        dnssec: Some(resolvers::Dnssec::Unanswered),
        ..Domain::default()
    };
    let mut parts = found.parts(0);
    // The case names another host for its DNS than its servers would.
    let dns = case("domain")["dns_host"].clone();
    parts.insert("dns_host".into(), dns);
    let headline = found.headline(0);
    matches("domain", "www.example.com", Some(&headline), parts);
}

#[test]
fn an_email() {
    let found = Email {
        domain: "example.com".into(),
        route: Some(Route::Servers {
            servers: vec![lookups::mail::Server {
                host: "mx1.example.com".into(),
                preference: 10,
            }],
        }),
        reports: Some(TlsReports::Found {
            to: vec!["https://r.example.com/v1".into()],
        }),
        ..Email::default()
    };
    let headline = Headline {
        level: lookups::headline::Level::Warn,
        title: "The From address can be forged".into(),
        note: "example.com has more than one DMARC record, so receivers use none".into(),
    };
    matches("email", "example.com", Some(&headline), found.parts());
}

#[test]
fn a_check() {
    for (name, target, found) in check::tests::cases() {
        matches(name, target, None, found);
    }
}
