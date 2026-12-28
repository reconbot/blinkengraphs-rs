use crate::{Day, Time, day::DAY, tidy};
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

impl Certificate {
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
