//! A certificate that vouches for a brand's logo (VMC or CMC), and the lists of those taken back.
//! The profile is https://datatracker.ietf.org/doc/draft-fetch-validation-vmc-wchuang/ section 4,
//! and the kinds of mark are in https://bimigroup.org/resources/VMC_Requirements_latest.pdf
//! section 7.1.4.2.2.

use crate::{
    Day, Time,
    der::{ASCII, Der, SEQUENCE, Signed, base64, oid},
    host_name,
};
use serde::{Serialize, Serializer};
use std::sync::LazyLock;

/// A Verified Mark Certificate is for a trademark or a government's mark; a Common one for a logo
/// that is only in use, or pending, or changed from the trademark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Verified,
    Common,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MarkCertificate {
    pub kind: Kind,
    /// In the certificate's words, such as "Registered Mark"; `None` in ones that don't say.
    pub mark: Option<String>,
    pub organization: Option<String>,
    pub issuer: Option<String>,
    pub names: Vec<String>,
    #[serde(skip)]
    pub starts: Time,
    #[serde(serialize_with = "as_day")]
    pub expires: Time,
    /// As embedded: gzipped SVG.
    #[serde(skip)]
    pub(crate) logo: Option<Vec<u8>>,
    #[serde(skip)]
    pub(crate) for_marks: bool,
    /// It carries proof of having been published in a Certificate Transparency log.
    #[serde(skip)]
    pub(crate) logged: bool,
    #[serde(skip)]
    pub(crate) revocation_lists: Vec<String>,
    #[serde(skip)]
    pub(crate) serial: Vec<u8>,
    #[serde(skip)]
    pub(crate) subject_name: Vec<u8>,
    #[serde(skip)]
    pub(crate) issuer_name: Vec<u8>,
    #[serde(skip)]
    pub(crate) der: Vec<u8>,
}

fn as_day<S: Serializer>(time: &Time, s: S) -> Result<S::Ok, S::Error> {
    Day::of(*time).serialize(s)
}

impl MarkCertificate {
    pub(crate) fn new(der: &[u8]) -> Option<MarkCertificate> {
        let [body, _, _] = Der::new(der)?.children()[..] else {
            return None;
        };
        let mut fields = body.children();
        if fields.first()?.tag == 0xA0 {
            fields.remove(0);
        }
        let [serial, _, issuer, validity, subject, _, more @ ..] = &fields[..] else {
            return None;
        };
        let [starts, expires] = validity.children()[..] else {
            return None;
        };
        let extensions: Vec<Vec<Der>> = more
            .iter()
            .find(|f| f.tag == 0xA3)
            .and_then(|f| f.children().first().map(Der::children))
            .unwrap_or_default()
            .iter()
            .map(Der::children)
            .collect();
        let value = |arcs: &[u32]| {
            let wanted = oid(arcs);
            let mut all = extensions.iter();
            let found = all.find(|e| e.first().is_some_and(|id| id.is_oid(&wanted)))?;
            Der::new(found.last()?.content)
        };
        let mark = named(subject, &[1, 3, 6, 1, 4, 1, 53_087, 1, 13]);
        let purpose = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 31]);
        Some(MarkCertificate {
            kind: match mark.as_deref() {
                None | Some("Registered Mark" | "Government Mark") => Kind::Verified,
                _ => Kind::Common,
            },
            mark,
            organization: named(subject, &[2, 5, 4, 10]),
            issuer: named(issuer, &[2, 5, 4, 10]),
            names: value(&[2, 5, 29, 17])
                .map_or(vec![], |v| v.children())
                .iter()
                .filter(|n| n.tag == 0x82)
                .map(|n| host_name(&n.text()))
                .collect(),
            starts: starts.time()?,
            expires: expires.time()?,
            logo: value(&[1, 3, 6, 1, 5, 5, 7, 1, 12]).and_then(|v| logo(&v)),
            for_marks: value(&[2, 5, 29, 37])
                .is_some_and(|v| v.children().iter().any(|p| p.is_oid(&purpose))),
            logged: value(&[1, 3, 6, 1, 4, 1, 11_129, 2, 4, 2]).is_some(),
            revocation_lists: value(&[2, 5, 29, 31])
                .map_or(vec![], |v| v.all(0x86))
                .iter()
                .map(Der::text)
                .filter(|u| u.to_lowercase().starts_with("http"))
                .collect(),
            serial: serial.content.into(),
            subject_name: subject.whole.into(),
            issuer_name: issuer.whole.into(),
            der: der.into(),
        })
    }

    /// A name covers the domain with any selector, or one selector at one domain (section 5.2).
    pub(crate) fn covers(&self, domains: &[String], selector: &str) -> bool {
        domains.iter().map(|d| host_name(d)).any(|d| {
            let own = format!("{selector}._bimi.{d}");
            self.names.iter().any(|n| *n == d || *n == own)
        })
    }
}

fn named(name: &Der, arcs: &[u32]) -> Option<String> {
    let wanted = oid(arcs);
    let parts = name.children().into_iter().flat_map(|set| set.children());
    parts.map(|p| p.children()).find_map(|p| match p[..] {
        [id, value] if id.is_oid(&wanted) => Some(value.text()),
        _ => None,
    })
}

/// The subject's logo (RFC 9399 section 4.1), not its issuer's or a community's.
fn logo(value: &Der) -> Option<Vec<u8>> {
    let subject = value.children().into_iter().find(|c| c.tag == 0xA2)?;
    let addresses = subject.all(ASCII).into_iter().map(|a| a.text());
    let svg = addresses
        .into_iter()
        .find(|a| a.to_lowercase().starts_with("data:image/svg+xml"))?;
    svg.split_once(',').map(|(_, data)| base64(data))
}

/// The certificates in a PEM file, in its order.
pub(crate) fn pem(text: &str) -> Vec<Vec<u8>> {
    text.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|p| p.split("-----END CERTIFICATE-----").next())
        .map(base64)
        .collect()
}

/// The roots of the issuers the BIMI Group lists, in DER. No system's own trust store has them.
pub static ROOTS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    pem(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/lookups/mark-roots.pem"
    )))
});

/// The certificates an issuer has taken back (RFC 5280 section 5).
pub(crate) struct RevocationList<'a> {
    pub signed: Signed<'a>,
    pub issuer_name: &'a [u8],
    pub next: Option<Time>,
    entries: Vec<Der<'a>>,
}

impl<'a> RevocationList<'a> {
    pub fn new(data: &'a [u8]) -> Option<RevocationList<'a>> {
        let parts = Der::new(data)?.children();
        let signed = Signed::new(&parts)?;
        let mut fields = parts[0].children();
        if fields.first()?.tag == 0x02 {
            fields.remove(0);
        }
        // The next update and the list may each be missing.
        let [_, issuer, this_update, more @ ..] = &fields[..] else {
            return None;
        };
        this_update.time()?;
        Some(RevocationList {
            signed,
            issuer_name: issuer.whole,
            next: more.first().and_then(Der::time),
            entries: more
                .iter()
                .find(|f| f.tag == SEQUENCE)
                .map_or(vec![], Der::children),
        })
    }

    pub fn contains(&self, serial: &[u8]) -> bool {
        let mut entries = self.entries.iter();
        entries.any(|e| Der::new(e.content).is_some_and(|s| s.content == serial))
    }
}
