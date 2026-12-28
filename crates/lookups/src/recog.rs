//! Rapid7's Recog: patterns that name the software behind what a service says about itself. Its
//! copyright notice has to ship with them.

use crate::printable;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{LazyLock, OnceLock},
};

pub const LICENSE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/lookups/recog/LICENSE"
));

/// Which of the things a service says is being read. The names are `patterns.json`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Ssh,
    Ftp,
    Smtp,
    Imap,
    Pop,
    Mysql,
    Http,
    Title,
    Realm,
    Rtsp,
    Telnet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    /// Where the matching pattern is in its family.
    pub index: usize,
    /// By Recog's own names, such as `service.product`.
    pub values: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pattern {
    pattern: String,
    #[serde(default)]
    ignore_case: bool,
    #[serde(default)]
    multiline: bool,
    #[serde(default)]
    values: BTreeMap<String, String>,
    #[serde(default)]
    groups: BTreeMap<String, usize>,
    /// Compiled on first use: there are some 1,800.
    #[serde(skip)]
    regex: OnceLock<Regex>,
}

static PATTERNS: LazyLock<HashMap<Family, Vec<Pattern>>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/lookups/recog/patterns.json"
    )))
    .expect("spec/lookups/recog/patterns.json")
});

impl Pattern {
    /// As Ruby reads them, which is what Recog is written for: `^` and `$` stop at every line.
    /// This engine never backtracks, so a stranger's text can't hold it up.
    fn regex(&self) -> &Regex {
        self.regex.get_or_init(|| {
            // ASCII there too, and far smaller to compile where one is repeated 512 times.
            let pattern = self.pattern.replace(r"\w", "[0-9A-Za-z_]");
            let pattern = pattern.replace(r"\d", "[0-9]");
            RegexBuilder::new(&pattern)
                .multi_line(true)
                .crlf(true)
                .case_insensitive(self.ignore_case)
                .dot_matches_new_line(self.multiline)
                .build()
                .unwrap_or_else(|e| panic!("{}: {e}", self.pattern))
        })
    }
}

impl Match {
    /// The first pattern that fits, as Recog orders them. One that fits and says nothing is a
    /// match too: Recog lists text such as "Login" so that nothing later claims it.
    pub fn find(family: Family, text: &str) -> Option<Match> {
        let most = crate::Checks::get().limits.recog_text;
        let end = text.char_indices().nth(most).map_or(text.len(), |c| c.0);
        let text = &text[..end];
        for (index, p) in PATTERNS.get(&family)?.iter().enumerate() {
            let Some(found) = p.regex().captures(text) else {
                continue;
            };
            let mut values = p.values.clone();
            for (name, group) in &p.groups {
                if let Some(m) = found.get(*group)
                    && !m.is_empty()
                {
                    values.insert(name.clone(), printable(m.as_str(), 100, 40));
                }
            }
            // A value such as "{hw.model} Firmware" is made of the others; without them it says
            // nothing. Only Recog's own are filled in: what the service sent may hold braces too.
            for (name, template) in &p.values {
                if !template.contains('{') || values[name] != *template {
                    continue;
                }
                let fill =
                    |t: String, (k, v): (&String, &String)| t.replace(&format!("{{{k}}}"), v);
                let whole = values.iter().fold(template.clone(), fill);
                if whole.contains('{') {
                    values.remove(name);
                } else {
                    values.insert(name.clone(), whole);
                }
            }
            return Some(Match { index, values });
        }
        None
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// The program and its version: "OpenSSH 9.6p1".
    pub fn software(&self) -> Option<String> {
        let product = self.get("service.product")?;
        let lower = product.to_lowercase();
        // "HTTPD" alone names nothing, where "OpenSSH" does without "OpenBSD" before it.
        let vague = lower.split(' ').all(|w| w.is_empty() || VAGUE.contains(&w));
        let vendor = self.get("service.vendor").filter(|_| vague);
        Some(words([vendor, Some(product), self.get("service.version")]))
    }

    /// The device it runs on: "Synology", "Ubiquiti UniFi Cloud Key".
    pub fn device(&self) -> Option<String> {
        named(self.get("hw.vendor"), self.get("hw.product"))
    }

    /// "Ubuntu Linux 24.04".
    pub fn system(&self) -> Option<String> {
        let product = self.get("os.product")?;
        let vendor = self.get("os.vendor");
        let vendor = vendor.filter(|v| !["Microsoft", "Apple"].contains(v));
        let name = named(vendor, Some(product));
        Some(words([name.as_deref(), self.get("os.version"), None]))
    }
}

fn words(parts: [Option<&str>; 3]) -> String {
    parts.into_iter().flatten().collect::<Vec<_>>().join(" ")
}

fn named(vendor: Option<&str>, product: Option<&str>) -> Option<String> {
    match (vendor, product) {
        (Some(v), Some(p)) if !p.to_lowercase().starts_with(&v.to_lowercase()) => {
            Some(format!("{v} {p}"))
        }
        (_, Some(name)) | (Some(name), None) => Some(name.into()),
        (None, None) => None,
    }
}

const VAGUE: [&str; 34] = [
    "httpd",
    "http",
    "ftp",
    "ftpd",
    "ssh",
    "smtp",
    "esmtp",
    "server",
    "web",
    "webserver",
    "mail",
    "service",
    "services",
    "daemon",
    "proxy",
    "gateway",
    "virtual",
    "environment",
    "collaboration",
    "media",
    "management",
    "agent",
    "access",
    "manager",
    "streaming",
    "engine",
    "messaging",
    "internet",
    "email",
    "e-mail",
    "security",
    "embedded",
    "secure",
    "print",
];
