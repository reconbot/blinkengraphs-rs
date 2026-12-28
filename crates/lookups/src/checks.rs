use serde::Deserialize;
use std::sync::LazyLock;

/// The spec's `lookups/checks.json`: how far each question goes.
#[derive(Debug, Deserialize)]
pub struct Checks {
    pub resolvers: Vec<Resolver>,
    pub timeouts_ms: Timeouts,
    pub limits: Limits,
    /// When a registration's end starts to matter: ICANN has registrars remind the owner about a
    /// month before.
    pub registration_ends_soon_days: i64,
    pub certificate_ends_soon: EndsSoon,
    /// What common mail services name their DKIM keys.
    pub dkim_selectors: Vec<String>,
    pub sending_servers: Vec<Provider>,
    /// A mail server known to be up.
    pub port_25_control: String,
    pub certificate_names: CertificateIndex,
}

/// Where the certificate index is, and how much of one of its files to read.
#[derive(Debug, Deserialize)]
pub struct CertificateIndex {
    pub url: String,
    pub blocks: usize,
}

/// A resolver anybody can use, asked what the rest of the internet sees.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Resolver {
    pub name: String,
    pub address: String,
}

/// The lesser of a number of days and a part of the certificate's life.
#[derive(Debug, Deserialize)]
pub struct EndsSoon {
    pub days: i64,
    pub life: f64,
}

/// How long each question may take, all of it.
#[derive(Debug, Deserialize)]
pub struct Timeouts {
    pub resolver: u64,
    pub name_server: u64,
    pub certificate: u64,
    pub web: u64,
    pub web_headers: u64,
    pub revocation_list: u64,
    pub whois: u64,
    pub mail: u64,
    pub port_connect: u64,
    pub port_first_byte: u64,
    /// After a byte, before taking it for the last.
    pub port_quiet: u64,
    pub port_total: u64,
}

#[derive(Debug, Deserialize)]
pub struct Limits {
    /// Of a domain's servers. Each is a connection of its own, and one DNS reply can name
    /// thousands.
    pub servers: usize,
    pub published_sending_servers: usize,
    pub alias_chain: usize,
    pub status: usize,
    /// The most a web reply's headers and its chunks' own lines may take.
    pub http_overhead_bytes: usize,
    pub recog_text: usize,
    pub file_bytes: usize,
    pub policy_bytes: usize,
    pub whois_bytes: usize,
    pub service_bytes: usize,
    pub ports_at_once: usize,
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
