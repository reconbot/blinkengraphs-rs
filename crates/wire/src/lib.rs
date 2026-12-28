//! The sockets behind the lookups and the speed test (spec `rules/lookups.md`, "A stranger writes
//! the replies"): every call here ends by itself, within its time in `lookups/checks.json`, and
//! keeps no more than its limit. What the replies mean is `lookups`' to say.

pub mod bimi;
pub mod certificate;
pub mod dns;
pub mod mail;
pub mod registry;
pub mod service;
pub mod speed;
mod tcp;
mod tls;
pub mod web;

use std::time::Duration;

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}
