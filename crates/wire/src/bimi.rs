use crate::{
    certificate::{AnyPurpose, leads_to},
    ms, tls,
    web::{Get, unzip},
};
use lookups::{Checks, Signed, Time, bimi::Tools, certificate::key, mark::ROOTS, policy::Failure};
use rustls::pki_types::{CertificateDer, TrustAnchor};
use std::sync::LazyLock;

/// The network and the cryptography a brand logo's checks need.
pub struct System;

impl Tools for System {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, Failure> {
        let get = Get {
            redirects: 5,
            ..Get::default()
        };
        get.file(url)
    }

    /// Issuers publish these over plain HTTP, since the list is signed.
    fn revocation_list(&self, url: &str) -> Option<Vec<u8>> {
        let get = Get {
            plain: true,
            within: ms(Checks::get().timeouts_ms.revocation_list),
            ..Get::default()
        };
        get.file(url).ok()
    }

    fn unzip(&self, data: &[u8]) -> Option<Vec<u8>> {
        unzip(data)
    }

    fn holds(&self, chain: &[&[u8]], at: Time) -> bool {
        // Only these roots: a certificate from a web server's issuer says nothing about a logo.
        static ANCHORS: LazyLock<Vec<TrustAnchor>> = LazyLock::new(|| anchors(&ROOTS));
        leads_to(&ANCHORS, chain, at, AnyPurpose)
    }

    fn signed(&self, certificate: &[u8], what: &Signed) -> bool {
        let Some((algorithm, key)) = key(certificate) else {
            return false;
        };
        tls::algorithms().all.iter().any(|a| {
            a.public_key_alg_id().as_ref() == algorithm
                && a.signature_alg_id().as_ref() == what.algorithm
                && a.verify_signature(key, what.body, what.signature).is_ok()
        })
    }
}

fn anchors(roots: &[Vec<u8>]) -> Vec<TrustAnchor<'static>> {
    let all = roots.iter().map(|r| CertificateDer::from(&r[..]));
    all.filter_map(|r| Some(webpki::anchor_from_trusted_cert(&r).ok()?.to_owned()))
        .collect()
}
