//! Where a domain's people hand in the mail they send. It is tested over TLS, on ports networks
//! leave open. It is seldom the MX, which takes other servers' mail and only on port 25: an MX
//! record can't name a port (RFC 8314 section 7.3).

use crate::{Ask, Checks, RecordType, Value, each, mail::Route};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    /// TLS from the first byte: `submissions`, port 465.
    Tls,
    /// TLS after a STARTTLS command: `submission`, port 587.
    StartTls,
}

/// How sure it is that this is the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Published,
    Provider,
    Guess,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub source: Source,
}

/// The servers to try, best first; the first that answers is the one shown. Empty only where the
/// domain says it offers none.
pub fn candidates(domain: &str, route: &Route, ask: Ask) -> Vec<Server> {
    let checks = Checks::get();
    let (mut out, mut declined) = (vec![], false);
    // RFC 8314 section 5.1 and RFC 6186, implicit TLS preferred.
    for (service, security) in [
        ("_submissions._tcp", Security::Tls),
        ("_submission._tcp", Security::StartTls),
    ] {
        let answer = ask(&format!("{service}.{domain}"), RecordType::Srv);
        let mut found: Vec<(u16, u16, &String)> = answer
            .records()
            .iter()
            .filter_map(|r| match &r.value {
                Value::Service {
                    priority,
                    port,
                    host,
                } => Some((*priority, *port, host)),
                _ => None,
            })
            .collect();
        // A target of "." means the service isn't offered (RFC 2782).
        declined |= !found.is_empty() && found.iter().all(|(_, _, host)| host.is_empty());
        found.retain(|(_, port, host)| !host.is_empty() && *port > 0);
        found.sort_by_key(|(priority, _, host)| (*priority, *host));
        found.truncate(checks.limits.published_sending_servers);
        out.extend(found.into_iter().map(|(_, port, host)| Server {
            host: host.clone(),
            port,
            security,
            source: Source::Published,
        }));
    }
    if !out.is_empty() || declined {
        return out;
    }
    let at = |host: &str, ports: &[u16], source| -> Vec<Server> {
        let server = |port: &u16| Server {
            host: host.into(),
            port: *port,
            security: if *port == 465 {
                Security::Tls
            } else {
                Security::StartTls
            },
            source,
        };
        ports.iter().map(server).collect()
    };
    let servers = match route {
        Route::Servers { servers } => &servers[..],
        _ => &[],
    };
    for p in &checks.sending_servers {
        let theirs = |host: &str| p.mx.iter().any(|end| host.ends_with(end.as_str()));
        if servers.iter().any(|s| theirs(&s.host)) {
            return at(&p.host, &p.ports, Source::Provider);
        }
    }
    let guesses = [format!("smtp.{domain}"), format!("mail.{domain}")];
    let first = servers.first().map(|s| &s.host);
    guesses
        .iter()
        .chain(first)
        .flat_map(|h| at(h, &[465, 587], Source::Guess))
        .collect()
}

/// What came of trying to send through one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum Reading {
    Secure {
        server: Server,
    },
    /// It answers, but its certificate isn't one this device trusts for that name.
    BadCertificate {
        server: Server,
    },
    /// It answers on 587 without offering TLS, so a password would travel in the clear.
    NoTls {
        server: Server,
    },
    Silent {
        server: Server,
    },
    /// Only guesses were left, and none answered: that is no fault of the domain's.
    NotFound,
    /// The domain says it offers none.
    None,
}

impl Reading {
    /// Tries `candidates` together, since silent ones each take their whole timeout. The best
    /// that works is the one reported; else the best that answered at all, since silence
    /// elsewhere says less.
    pub fn first_of(candidates: &[Server], attempt: impl Fn(&Server) -> Reading + Sync) -> Reading {
        let Some(first) = candidates.first() else {
            return Reading::None;
        };
        let readings = each(candidates, attempt);
        let mut answered = None;
        for (server, reading) in candidates.iter().zip(readings) {
            match reading {
                Reading::Secure { .. } => return reading,
                // Any host may answer a guessed name, so only a known server is blamed.
                Reading::BadCertificate { .. } | Reading::NoTls { .. }
                    if server.source != Source::Guess =>
                {
                    answered = answered.or(Some(reading));
                }
                _ => {}
            }
        }
        answered.unwrap_or_else(|| match first.source {
            Source::Guess => Reading::NotFound,
            _ => Reading::Silent {
                server: first.clone(),
            },
        })
    }
}
