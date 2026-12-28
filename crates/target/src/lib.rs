//! The Chosen Target (spec `rules/target.md`): reading what a person typed, the Probes it takes,
//! and its own fault beside the network's Verdict.

mod judge;
mod plan;

pub use judge::{Judge, NotSent, Reading, Shown, Standing};
pub use plan::{Check, IpVersion, Item, Options, Plan};

use model::{Family, Probe, Target as Host};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

/// What a link was, where the target was typed as a web link that differs from its bare host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Web {
    Http,
    Https,
}

impl Web {
    pub fn word(self) -> &'static str {
        match self {
            Web::Http => "http",
            Web::Https => "https",
        }
    }

    fn port(self) -> u16 {
        match self {
            Web::Http => 80,
            Web::Https => 443,
        }
    }
}

/// The one host a person asks about.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Chosen {
    /// `Gateway`, `Addr` or `Name`.
    pub host: Host,
    /// `None` unless typed, or at its link's default.
    pub port: Option<u16>,
    pub web: Option<Web>,
}

#[derive(Deserialize)]
struct Preset {
    name: String,
    ip4: Option<Ipv4Addr>,
    ip6: Option<Ipv6Addr>,
}

impl Preset {
    fn host(&self) -> Host {
        self.ip4.map_or(Host::Gateway, |a| Host::Addr(a.into()))
    }

    fn is(&self, host: &Host) -> bool {
        self.host() == *host || self.ip6.is_some_and(|a| Host::Addr(a.into()) == *host)
    }
}

/// Spec `check-up.json` `presets`.
fn presets() -> &'static [Preset] {
    #[derive(Deserialize)]
    struct CheckUp {
        presets: Vec<Preset>,
    }
    static PRESETS: OnceLock<Vec<Preset>> = OnceLock::new();
    PRESETS.get_or_init(|| {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../spec/check-up.json"
        ));
        serde_json::from_str::<CheckUp>(text)
            .expect("spec/check-up.json has presets")
            .presets
    })
}

impl Default for Chosen {
    /// The first preset.
    fn default() -> Self {
        Chosen::bare(presets()[0].host())
    }
}

impl Chosen {
    fn bare(host: Host) -> Self {
        Chosen {
            host,
            port: None,
            web: None,
        }
    }

    /// Reads a name, an address, `host:port` or a link of any scheme; `None` when no host is in
    /// it. A link's path, query and user are dropped: they may be private, and no check needs them.
    pub fn read(text: &str) -> Option<Chosen> {
        let text = text.trim();
        if let Some(p) = presets().iter().find(|p| p.name.eq_ignore_ascii_case(text)) {
            return Some(Chosen::bare(p.host()));
        }
        // All colons, so it is read before a port is looked for.
        if let Ok(a) = text.parse::<Ipv6Addr>() {
            return Some(Chosen::bare(Host::Addr(a.into())));
        }
        let (scheme, rest) = match text.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => (String::new(), text),
        };
        let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
        let rest = rest.rsplit_once('@').map_or(rest, |(_, r)| r);
        // The root dot of a fully qualified name.
        let rest = rest.strip_suffix('.').unwrap_or(rest);
        let has_port = if rest.starts_with('[') {
            !rest.ends_with(']')
        } else {
            rest.contains(':')
        };
        // `tcp` takes a host of any form and keeps every port, so the Probe rules say what a host is.
        let probe: Probe = format!("tcp://{rest}{}", if has_port { "" } else { ":1" })
            .parse()
            .ok()?;
        match &probe.target {
            Host::SystemResolver => return None,
            Host::Name(n) if !is_name(n) => return None,
            _ => {}
        }
        let web = match scheme.as_str() {
            "http" => Some(Web::Http),
            "https" => Some(Web::Https),
            _ => None,
        };
        let port = probe
            .port()
            .filter(|p| has_port && Some(*p) != web.map(Web::port));
        // HTTPS at its own port is what a bare host gets too, so the two are one target.
        let web = web.filter(|w| *w == Web::Http || port.is_some());
        Some(Chosen {
            host: probe.target,
            port,
            web,
        })
    }

    fn preset(&self) -> Option<&'static Preset> {
        presets().iter().find(|p| p.is(&self.host))
    }

    /// What to call it: the preset's name at either of its addresses, or the host.
    pub fn name(&self) -> String {
        self.preset()
            .map_or_else(|| self.host.to_string(), |p| p.name.clone())
    }

    /// Text that reads as this target.
    pub fn text(&self) -> String {
        if let Some(p) = presets().iter().find(|p| *self == Chosen::bare(p.host())) {
            return p.name.clone();
        }
        let host = match &self.host {
            Host::Addr(IpAddr::V6(a)) if self.port.is_some() || self.web.is_some() => {
                format!("[{a}]")
            }
            h => h.to_string(),
        };
        let scheme = self
            .web
            .map_or(String::new(), |w| format!("{}://", w.word()));
        let port = self.port.map_or(String::new(), |p| format!(":{p}"));
        format!("{scheme}{host}{port}")
    }

    /// Whether it is on the person's own network, where a fault past the router doesn't explain
    /// its silence.
    pub fn is_local(&self) -> bool {
        match &self.host {
            Host::Gateway => true,
            Host::Addr(IpAddr::V4(a)) => a.is_private() || a.is_link_local(),
            Host::Addr(IpAddr::V6(a)) => a.is_unique_local() || a.is_unicast_link_local(),
            Host::Name(n) => {
                !n.contains('.')
                    || [".local", ".lan", ".home.arpa"]
                        .iter()
                        .any(|end| n.ends_with(end))
            }
            Host::SystemResolver | Host::Item(_) => false,
        }
    }

    /// Whether DNS has to find it.
    pub fn is_name(&self) -> bool {
        matches!(self.host, Host::Name(_))
    }

    /// Its host over one IP version, if it has one: an address has its own only, except a
    /// preset, which has both.
    fn over(&self, family: Family) -> Option<Host> {
        match &self.host {
            Host::Gateway => (family == Family::V4).then_some(Host::Gateway),
            Host::Addr(a) if Family::of(*a) == family => Some(self.host.clone()),
            Host::Addr(IpAddr::V4(_)) => self.preset()?.ip6.map(|a| Host::Addr(a.into())),
            Host::Addr(IpAddr::V6(_)) => None,
            h => Some(h.clone()),
        }
    }
}

/// A host name in RFC 1123 labels, `_` allowed. An all-numeric one, such as `1.2.3`, is a
/// malformed address. The Probe parser takes more: refusing a saved Probe there would lose the
/// person's whole settings file.
fn is_name(text: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    };
    text.len() <= 253
        && text.split('.').all(label)
        && text.bytes().any(|c| !c.is_ascii_digit() && c != b'.')
}
