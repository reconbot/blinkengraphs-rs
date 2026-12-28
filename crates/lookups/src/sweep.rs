use crate::{
    headline::{Headline, Level, says},
    service::Service,
};
use std::collections::BTreeMap;

/// What came of trying one port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortReading {
    Open(Service),
    /// The host answered that nothing listens there.
    Closed,
    /// Nothing came back: a firewall there, or this network, dropped it.
    Silent,
    /// Local Network access is off, so the system sent nothing.
    Denied,
    /// The name has no address.
    NoAddress,
}

/// Every port tried on one host.
#[derive(Clone, Debug, Default)]
pub struct Sweep {
    pub readings: BTreeMap<u16, PortReading>,
    pub total: usize,
}

impl Sweep {
    pub fn services(&self) -> impl Iterator<Item = &Service> {
        self.readings.values().filter_map(|r| match r {
            PortReading::Open(s) => Some(s),
            _ => None,
        })
    }

    fn any(&self, reading: PortReading) -> bool {
        self.readings.values().any(|r| *r == reading)
    }

    /// Nearly every port "open" and few saying what they are: a proxy, VPN or firewall is
    /// accepting the connections, so they say nothing of the host.
    fn is_intercepted(&self) -> bool {
        let open = self.services().count();
        let identified = self.services().filter(|s| s.identified).count();
        open * 10 >= self.total * 8 && identified * 3 < open
    }

    /// `None` until every port has been tried. `setting`: how to turn Local Network access on
    /// here.
    pub fn headline(&self, host: &str, setting: &str) -> Option<Headline> {
        use Level::*;
        if self.readings.len() < self.total {
            return None;
        }
        if self.is_intercepted() {
            let note = "Something on the way, such as a VPN or firewall, accepts every connection.";
            return Some(says(Unknown, "Can't tell what's open", note));
        }
        let (open, total) = (self.services().count(), self.total);
        if open == 0 {
            return Some(if self.any(PortReading::Denied) {
                says(Unknown, "Local Network is off", setting)
            } else if self.any(PortReading::NoAddress) {
                let note = format!("{host} has no address to connect to.");
                says(Unknown, "No address", note)
            } else if !self.any(PortReading::Closed) {
                let note = format!("{host} may be off, or a firewall may be hiding it.");
                says(Unknown, "Nothing answered", note)
            } else {
                let note = format!("{host} answers, but none of the {total} common ports is open.");
                says(Fine, "No services found", note)
            });
        }
        let title = match open {
            1 => "1 service found".into(),
            n => format!("{n} services found"),
        };
        let warned = self.services().filter(|s| s.warning.is_some());
        let warned: Vec<String> = warned
            .map(|s| format!("port {}, {}", s.port, s.name))
            .collect();
        Some(if warned.is_empty() {
            says(Fine, title, format!("Of {total} common ports on {host}."))
        } else {
            says(Warn, title, format!("Check {}.", warned.join(", and ")))
        })
    }
}
