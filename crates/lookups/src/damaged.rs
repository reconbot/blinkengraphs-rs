//! Whatever a server sends, reading it ends without a panic, and soon (spec `rules/lookups.md`,
//! "Every reader is fuzzed").

use crate::*;
use std::time::{Duration, Instant};

/// Copies of `whole` with a few bytes changed, moved or repeated, and most of them cut short.
fn each_damaged(times: usize, whole: &[u8], mut read: impl FnMut(&[u8])) {
    let mut seed = 0x2545_F491_4F6C_DD1D_u64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize % below
    };
    read(whole);
    for _ in 0..times {
        let mut m = whole.to_vec();
        for _ in 0..1 + random(4) {
            let (at, from) = (random(m.len()), random(m.len()));
            match random(4) {
                0 => m[at] = m[from],
                1 => {
                    let part = m[from..m.len().min(from + random(40))].to_vec();
                    m.splice(at..at, part);
                }
                _ => m[at] = random(256) as u8,
            }
        }
        if random(4) > 0 {
            m.truncate(1 + random(m.len()));
        }
        read(&m);
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let vectors = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/lookups/");
    std::fs::read(format!("{vectors}{name}")).unwrap()
}

fn longest(file: &str, key: &str) -> Vec<u8> {
    longest_of(file, "cases", key)
}

/// The longest in one of a file's lists, which has the most in it.
fn longest_of(file: &str, list: &str, key: &str) -> Vec<u8> {
    let file: serde_json::Value = serde_json::from_slice(&fixture(file)).unwrap();
    let cases = file[list].as_array().unwrap().iter();
    let texts = cases.filter_map(|c| match &c[key] {
        serde_json::Value::String(s) => Some(s.clone().into_bytes()),
        serde_json::Value::Null => None,
        json => Some(json.to_string().into_bytes()),
    });
    texts.max_by_key(Vec::len).unwrap()
}

#[test]
fn dns_replies() {
    let mut whole = Question::new("a.test", RecordType::Mx).message(7).unwrap();
    whole[2] = 0x80;
    whole[7] = 9;
    let name = [0xC0, 12];
    for (kind, data) in [
        (RecordType::Mx, vec![0, 5, 1, b'b', 0xC0, 12]),
        (RecordType::Txt, vec![2, b'h', b'i', 1, b'!']),
        (RecordType::A, vec![192, 0, 2, 1]),
        (RecordType::Aaaa, [0x20, 1, 0xD, 0xB8].repeat(4)),
        (
            RecordType::Caa,
            vec![0, 5, b'i', b's', b's', b'u', b'e', b'x'],
        ),
        (RecordType::Srv, vec![0, 1, 0, 0, 1, 0xD1, 0xC0, 12]),
        (RecordType::Soa, vec![0xC0, 12, 0xC0, 12, 0, 0, 0, 1]),
        (RecordType::Ns, name.to_vec()),
        (RecordType::Dnskey, vec![1]),
    ] {
        whole.extend(name);
        whole.extend((kind as u16).to_be_bytes());
        whole.extend([0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
        whole.extend(data);
    }
    assert_eq!(Reply::read(&whole, 7).unwrap().answers.len(), 9);
    each_damaged(100_000, &whole, |m| {
        Reply::read(m, 7);
    });
}

#[test]
fn certificates_and_lists() {
    let file = String::from_utf8(fixture("bimi/good.pem")).unwrap();
    let whole = mark::pem(&file).swap_remove(0);
    assert!(mark::MarkCertificate::new(&whole).is_some());
    each_damaged(20_000, &whole, |m| {
        mark::MarkCertificate::new(m);
    });
    each_damaged(20_000, &whole, |m| {
        certificate::key(m);
        certificate::issuer_address(m);
        certificate::Certificate::read(&[m, m], "a.test", true, true);
    });
    let whole = fixture("bimi/root.crl");
    assert!(mark::RevocationList::new(&whole).is_some());
    each_damaged(20_000, &whole, |m| {
        if let Some(list) = mark::RevocationList::new(m) {
            list.contains(&[1]);
        }
    });
}

#[test]
fn logos_and_pages() {
    let logo = fixture("bimi/logo.svg");
    each_damaged(20_000, &logo, |m| {
        logo::BrandLogo::new(m);
    });
    let page = longest("built-with.json", "html");
    let headers = [("server".to_string(), "nginx/1.2".to_string())].into();
    each_damaged(5_000, &page, |m| {
        built_with::read(m, &headers, &[], "www.a.test");
    });
}

#[test]
fn replies_in_text() {
    let whois = longest("registration-whois.json", "reply");
    each_damaged(5_000, &whois, |m| {
        whois::read(&String::from_utf8_lossy(m), "a.test");
    });
    let whois = longest_of("registration-contacts.json", "whois", "reply");
    each_damaged(5_000, &whois, |m| {
        contacts::whois(&String::from_utf8_lossy(m));
    });
    let rdap = longest_of("registration-contacts.json", "rdap", "rdap");
    each_damaged(20_000, &rdap, |m| {
        if let Ok(json) = serde_json::from_slice(m) {
            contacts::rdap(&json);
        }
    });
    let reply = longest("web-reply.json", "text");
    each_damaged(20_000, &reply, |m| {
        let mut reply = web::WebReply::new(1000, false);
        let _ = reply.append(m).and_then(|()| reply.close());
        assert!(reply.body.len() <= 1000);
    });
}

#[test]
fn certificate_index() {
    let vectors = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/certificate-names/"
    );
    let read = |name: &str| std::fs::read(format!("{vectors}{name}")).unwrap();
    for (file, domain, times) in [("recent", "wide.test", 5_000), ("main", "big.example", 300)] {
        let list = format!(r#"{{"indexes":[{{"path":"{file}"}}]}}"#);
        each_damaged(times, &read(&format!("indexes/{file}.ctn")), |m| {
            names::search(domain, 2, &|path, range| {
                let Some(range) = range else {
                    assert_eq!(path, "current.json");
                    return Some(list.clone().into_bytes());
                };
                let end = m.len().min(range.end as usize);
                Some(m[end.min(range.start as usize)..end].to_vec())
            });
        });
    }
}

/// Each made to be slow, or deep.
#[test]
fn hostile_pages_and_logos() {
    let page = |html: String| {
        built_with::read(html.as_bytes(), &Default::default(), &[], "www.a.test");
    };
    let logo = |svg: String| {
        logo::BrandLogo::new(svg.as_bytes());
    };
    let n = 100_000;
    let slow: [(&str, &dyn Fn()); 9] = [
        ("open tags", &|| page("<".repeat(n))),
        ("comments", &|| page("<!--".repeat(n))),
        ("scripts", &|| page("<script>".repeat(n))),
        ("one attribute a tag", &|| page("<a =".repeat(n))),
        ("addresses", &|| {
            page(format!("<script>{}", "'//a.test/".repeat(n / 4)))
        }),
        ("dashes", &|| {
            page(format!("<script src='/{}'>", "a-1.".repeat(50)).repeat(n / 100))
        }),
        ("nested", &|| logo("<g>".repeat(n))),
        ("closed", &|| {
            logo(format!(
                "<svg>{}{}</svg>",
                "<g>".repeat(n),
                "</g>".repeat(n)
            ))
        }),
        ("entities", &|| {
            let mut dtd = "<!ENTITY a0 'aaaaaaaaaa'>".to_string();
            for i in 1..20 {
                dtd += &format!("<!ENTITY a{i} '{}'>", format!("&a{};", i - 1).repeat(10));
            }
            logo(format!("<!DOCTYPE svg [{dtd}]><svg>&a19;</svg>"));
        }),
    ];
    for (name, read) in slow {
        let start = Instant::now();
        read();
        let took = start.elapsed();
        assert!(took < Duration::from_secs(10), "{name} took {took:?}");
        println!("{name}: {took:?}");
    }
}
