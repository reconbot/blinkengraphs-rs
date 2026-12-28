use serde::Deserialize;
use std::sync::LazyLock;

/// The spec's `lookups/checks.json`: how far each question goes.
#[derive(Debug, Deserialize)]
pub struct Checks {
    pub resolvers: Vec<Resolver>,
    pub limits: Limits,
    /// What common mail services name their DKIM keys.
    pub dkim_selectors: Vec<String>,
    pub sending_servers: Vec<Provider>,
    /// A mail server known to be up.
    pub port_25_control: String,
}

/// A resolver anybody can use, asked what the rest of the internet sees.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Resolver {
    pub name: String,
    pub address: String,
}

#[derive(Debug, Deserialize)]
pub struct Limits {
    /// Of a domain's servers. Each is a connection of its own, and one DNS reply can name
    /// thousands.
    pub servers: usize,
    pub published_sending_servers: usize,
    pub alias_chain: usize,
    pub spf_names: usize,
    pub spf_senders_per_record: usize,
    pub spf_addresses_per_host: usize,
}

/// What a mail service tells its customers to send through, by the end of its MX names.
#[derive(Debug, Deserialize)]
pub struct Provider {
    pub mx: Vec<String>,
    pub host: String,
    pub ports: Vec<u16>,
}

static CHECKS: LazyLock<Checks> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/lookups/checks.json"
    )))
    .expect("spec/lookups/checks.json")
});

impl Checks {
    pub fn get() -> &'static Checks {
        &CHECKS
    }
}
