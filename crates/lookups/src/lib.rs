//! What the target's DNS, registration and mail records mean (spec `rules/lookups.md`, `rules/domain.md`,
//! `rules/email.md`). No sockets: a program passes in how it asks.
//!
//! What serializes does so in the shape the spec's vectors give it, which is also the shape of
//! the command line's `--json` parts (spec `rules/cli.md`, Records).

pub mod bimi;
pub mod built_with;
pub mod certificate;
mod checks;
pub mod companies;
pub mod contacts;
#[cfg(test)]
mod damaged;
mod day;
mod der;
pub mod dkim;
pub mod dmarc;
pub mod dns;
pub mod headline;
pub mod logo;
pub mod mail;
pub mod mark;
pub mod names;
pub mod policy;
pub mod recog;
pub mod registration;
pub mod resolvers;
pub mod senders;
pub mod sending;
pub mod service;
pub mod spf;
pub mod sweep;
pub mod term;
pub mod text;
pub mod web;
mod web_page;
pub mod whois;
mod x509;

pub use checks::Checks;
pub use day::{Day, Time};
pub use der::Signed;
pub use dns::{Answer, Ask, Exchange, Question, Record, RecordType, Reply, Value, Zone, host_name};
pub use text::{listed, printable, tidy};

/// `f` of every item at once, in the items' order. Each is a wait on the network, not work.
pub fn each<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    std::thread::scope(|s| {
        let running: Vec<_> = items.iter().map(|i| s.spawn(|| f(i))).collect();
        running.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

/// `tag=value; tag=value`, as DMARC and DKIM records are written (RFC 6376 section 3.2).
pub(crate) fn tags(record: &str) -> Vec<(String, &str)> {
    record
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(name, value)| (name.trim().to_lowercase(), value.trim()))
        .collect()
}

pub(crate) fn tag<'a>(tags: &[(String, &'a str)], name: &str) -> Option<&'a str> {
    tags.iter().find(|(n, _)| n == name).map(|(_, v)| *v)
}
