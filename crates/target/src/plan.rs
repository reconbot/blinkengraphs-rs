use crate::{Chosen, Web};
use config::{Config, ProbeGroup, Row};
use model::{Family, Probe, Role, Scheme, Target as Host};

/// One way of reaching the target, in the order they are listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Check {
    Ping,
    Web,
    Dns,
    Port,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpVersion {
    #[default]
    Both,
    V4,
    V6,
}

impl IpVersion {
    fn has(self, family: Family) -> bool {
        match self {
            IpVersion::Both => true,
            IpVersion::V4 => family != Family::V6,
            IpVersion::V6 => family != Family::V4,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    /// The adapter everything goes out on; `None` follows the default route.
    pub via: Option<String>,
    pub interval_ms: u64,
    pub ip_version: IpVersion,
    pub off: Vec<Check>,
    /// The TCP check's, where none was typed.
    pub port: Option<u16>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            via: None,
            interval_ms: 1000,
            ip_version: IpVersion::Both,
            off: vec![],
            port: None,
        }
    }
}

/// One Target Check.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub check: Check,
    pub probe: Probe,
    /// "Ping IPv4"; the IP version only where the check runs over both.
    pub label: String,
}

/// What one target takes (spec `rules/target.md`, Target Checks).
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    pub target: Chosen,
    pub items: Vec<Item>,
    /// The Hop Traces to it.
    pub traces: Vec<Probe>,
    /// What to run: the network's Diagnostics, judged by hosts other than the target, and the
    /// target's checks and traces as the one Probe Group.
    pub config: Config,
}

impl Plan {
    pub fn new(target: Chosen, options: &Options, mut config: Config) -> Plan {
        let families: Vec<Family> = [Family::V4, Family::V6]
            .into_iter()
            .filter(|f| options.ip_version.has(*f) && target.over(*f).is_some())
            .collect();
        let probe = |scheme: Scheme, family: Family| -> Option<Probe> {
            let host = target.over(family)?;
            let mut p = Probe::new(scheme, host);
            // An address has its own, and without one the Gateway's ping is Diagnostics' Probe,
            // so it runs once.
            if matches!(p.target, Host::Name(_)) {
                p.family = family;
            }
            p.via = options.via.clone();
            Some(p)
        };
        let port = target
            .port
            .filter(|_| target.web.is_none())
            .or(options.port);
        let mut items = Vec::new();
        for check in [Check::Ping, Check::Web, Check::Dns, Check::Port] {
            let (name, scheme) = match check {
                Check::Ping => ("Ping".to_string(), Scheme::Icmp),
                Check::Web => {
                    let tls = target.web != Some(Web::Http);
                    let scheme = Scheme::Http {
                        tls,
                        port: target.port.filter(|_| target.web.is_some()),
                        path: "/".into(),
                    };
                    (if tls { "HTTPS" } else { "HTTP" }.to_string(), scheme)
                }
                Check::Dns => {
                    let scheme = Probe::dns(Host::Gateway).scheme;
                    ("DNS".to_string(), scheme)
                }
                Check::Port => match port {
                    Some(p) => (format!("TCP {p}"), Scheme::Tcp(p)),
                    None => continue,
                },
            };
            if options.off.contains(&check) {
                continue;
            }
            // Enough to know the service is up: the first version only.
            let once = matches!(check, Check::Dns | Check::Port);
            for &family in families.iter().take(if once { 1 } else { 2 }) {
                let label = match family {
                    _ if once || families.len() == 1 => name.clone(),
                    Family::V6 => format!("{name} IPv6"),
                    _ => format!("{name} IPv4"),
                };
                items.extend(probe(scheme.clone(), family).map(|probe| Item {
                    check,
                    probe,
                    label,
                }));
            }
        }
        // The Gateway is the first hop, so a trace to it says nothing.
        let traces: Vec<Probe> = families
            .iter()
            .filter(|_| target.host != Host::Gateway)
            .filter_map(|&f| probe(Scheme::Trace { tcp: None }, f))
            .collect();

        let d = &mut config.diagnostics;
        d.via = options.via.clone().unwrap_or_else(|| "auto".into());
        d.interval_ms = options.interval_ms.min(1000);
        d.chosen = [Family::V4, Family::V6]
            .into_iter()
            .filter_map(|f| target.over(f))
            .chain([target.host.clone()])
            .collect();
        for m in &mut d.members {
            let own = m.row.options.interval_ms.unwrap_or(0);
            m.row.options.interval_ms = Some(own.max(options.interval_ms));
            // Only the target is traced, and both public addresses are looked up whichever
            // version is checked.
            let traced = matches!(m.role, Role::TraceIp4 | Role::TraceIp6);
            let address = matches!(m.role, Role::PublicIp4 | Role::PublicIp6);
            if traced || (!address && !options.ip_version.has(m.role.family())) {
                m.row.options.enabled = Some(false);
            }
        }
        let row = |url: &Probe, label: String| {
            let mut r = Row::new(url.clone());
            r.options.label = Some(label);
            r
        };
        let mut group = ProbeGroup::new(target.name());
        group.interval_ms = options.interval_ms;
        group.probes = items
            .iter()
            .map(|i| row(&i.probe, i.label.clone()))
            .chain(traces.iter().map(|t| row(t, target.name())))
            .collect();
        config.groups = vec![group];
        Plan {
            target,
            items,
            traces,
            config,
        }
    }
}
