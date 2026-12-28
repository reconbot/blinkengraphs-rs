use crate::{
    Day, Time,
    day::DAY,
    der::BITS,
    tidy,
    x509::{X509, named},
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Fault {
    Expired,
    NotYetValid,
    /// Nobody this computer trusts vouches for it, as with one a router or NAS signs itself.
    Untrusted,
    WrongName,
}

/// The certificate a web server shows, and whether a browser would accept it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// Whom it is for, in its own words: usually one of its names.
    pub subject: String,
    /// Who signed it; `None` when the server sent no more than its own certificate.
    pub issuer: Option<String>,
    pub starts: Time,
    pub expires: Time,
    /// The chain holds.
    pub trusted: bool,
    /// It holds for this host too.
    pub named: bool,
}

/// What came of asking a web server for its certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reading {
    Found(Certificate),
    /// Nothing there speaks TLS on the port.
    None,
    Unanswered,
}

/// What a record says of a certificate, at one moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Judged {
    pub fault: Option<Fault>,
    pub ends_soon: bool,
    pub subject: String,
    pub issuer: Option<String>,
    pub starts: Day,
    pub expires: Day,
}

/// The key a certificate vouches for: its algorithm, as [`crate::Signed`] writes one, and itself.
pub fn key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let [algorithm, key] = X509::new(der)?.key.children()[..] else {
        return None;
    };
    // A bit string leads with how many bits of its last byte are unused.
    let key = key.content.strip_prefix(&[0]).filter(|_| key.tag == BITS)?;
    Some((algorithm.content, key))
}

/// Where the certificate of a certificate's issuer can be had, for a server that forgot to send it
/// (RFC 5280 section 4.2.2.1).
pub fn issuer_address(der: &[u8]) -> Option<String> {
    let found = X509::new(der)?.extension(&[1, 3, 6, 1, 5, 5, 7, 1, 1])?;
    let ca_issuers = crate::der::oid(&[1, 3, 6, 1, 5, 5, 7, 48, 2]);
    let mut all = found.children().into_iter().map(|a| a.children());
    all.find_map(|a| match a[..] {
        [method, address] if method.is_oid(&ca_issuers) && address.tag == 0x86 => {
            Some(address.text())
        }
        _ => None,
    })
}

impl Certificate {
    /// `chain`: as the server sent it, its own first. `None` when that can't be read.
    pub fn read(chain: &[&[u8]], host: &str, trusted: bool, named: bool) -> Option<Certificate> {
        let own = X509::new(chain.first()?)?;
        Some(Certificate {
            subject: summary(&own).unwrap_or_else(|| host.into()),
            issuer: (chain.get(1))
                .and_then(|c| X509::new(c))
                .and_then(|c| summary(&c)),
            starts: own.starts,
            expires: own.expires,
            trusted,
            named,
        })
    }

    pub fn fault(&self, now: Time) -> Option<Fault> {
        if now > self.expires {
            Some(Fault::Expired)
        } else if now < self.starts {
            Some(Fault::NotYetValid)
        } else if !self.trusted {
            Some(Fault::Untrusted)
        } else {
            (!self.named).then_some(Fault::WrongName)
        }
    }

    /// Time left when a renewal is overdue: two weeks, or less for one that never lasts long.
    /// They are renewed with about a third of their life left, and lives run from six days to
    /// 200.
    pub fn ends_soon(&self, now: Time) -> bool {
        let soon = &crate::Checks::get().certificate_ends_soon;
        let life = (self.expires - self.starts) as f64 * soon.life;
        self.fault(now).is_none()
            && ((self.expires - now) as f64) < life.min((soon.days * DAY) as f64)
    }

    pub fn judged(&self, now: Time) -> Judged {
        Judged {
            fault: self.fault(now),
            ends_soon: self.ends_soon(now),
            subject: tidy(&self.subject),
            issuer: self.issuer.as_deref().map(tidy),
            starts: Day::of(self.starts),
            expires: Day::of(self.expires),
        }
    }
}

/// What to call it: its common name, or else the organization's.
fn summary(c: &X509) -> Option<String> {
    named(&c.subject, &[2, 5, 4, 3]).or_else(|| named(&c.subject, &[2, 5, 4, 10]))
}
