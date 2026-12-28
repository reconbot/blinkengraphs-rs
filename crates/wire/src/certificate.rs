//! What a web server shows for itself, read even where a browser would refuse it.

use crate::{
    ms, tcp,
    tls::{self, Trust},
    web,
};
use lookups::{
    Checks,
    certificate::{Certificate, Reading, issuer_address},
};
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use std::time::{Duration, Instant, SystemTime};
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage};

/// The handshake ends there, so no request is sent.
pub fn read(host: &str, port: u16) -> Reading {
    let ends = Instant::now() + ms(Checks::get().timeouts_ms.certificate);
    let line = match tcp::connect(host, port, ends) {
        Ok(line) => line,
        Err(tcp::Fault::Refused) => return Reading::None,
        Err(_) => return Reading::Unanswered,
    };
    let session = match tls::secure(line, host, Trust::Any) {
        Ok(session) => session,
        Err(tls::Fault::Silent) => return Reading::Unanswered,
        Err(_) => return Reading::None,
    };
    let sent = session.conn.peer_certificates().unwrap_or_default();
    let mut chain: Vec<&[u8]> = sent.iter().map(|c| &**c).collect();
    let roots = &tls::ROOTS.roots;
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let now = now.unwrap_or_default().as_secs() as i64;
    let holds = |chain: &[&[u8]]| leads_to(roots, chain, now, KeyUsage::server_auth());
    // A browser fetches a certificate the server forgot to send.
    let fetched = (!holds(&chain))
        .then(|| missing(chain.last()?, ends))
        .flatten();
    let sent = chain.clone();
    chain.extend(fetched.as_deref());
    // On its last valid day, where that has passed: "expired" is the news then, not "untrusted".
    let own = Certificate::read(&sent, host, false, false);
    let trusted = holds(&chain)
        || own.is_some_and(|c| {
            let at = now.max(c.starts).min(c.expires);
            at != now && leads_to(roots, &chain, at, KeyUsage::server_auth())
        });
    let named = trusted && sent.first().is_some_and(|own| is_for(own, host));
    Certificate::read(&sent, host, trusted, named).map_or(Reading::None, Reading::Found)
}

/// Over plain HTTP, as issuers publish it; the chain it completes has to hold all the same.
fn missing(last: &[u8], ends: Instant) -> Option<Vec<u8>> {
    let within = tcp::left(ends).min(Duration::from_secs(3));
    let get = web::Get {
        plain: true,
        within,
        ..web::Get::default()
    };
    get.file(&issuer_address(last)?).ok()
}

fn is_for(own: &[u8], host: &str) -> bool {
    let own = CertificateDer::from(own);
    let certificate = EndEntityCert::try_from(&own);
    let name = ServerName::try_from(host);
    matches!((certificate, name), (Ok(c), Ok(n)) if c.verify_is_valid_for_subject_name(&n).is_ok())
}

/// Whether a chain, its own certificate first, leads to a root, at a time in seconds since 1970.
pub(crate) fn leads_to(
    roots: &[TrustAnchor],
    chain: &[&[u8]],
    at: i64,
    purpose: impl ExtendedKeyUsageValidator,
) -> bool {
    let Some((own, above)) = chain.split_first() else {
        return false;
    };
    let own = CertificateDer::from(*own);
    let above: Vec<_> = above.iter().map(|c| CertificateDer::from(*c)).collect();
    let at = UnixTime::since_unix_epoch(Duration::from_secs(at.max(0) as u64));
    let Ok(own) = EndEntityCert::try_from(&own) else {
        return false;
    };
    own.verify_for_usage(
        tls::algorithms().all,
        roots,
        &above,
        at,
        purpose,
        None,
        None,
    )
    .is_ok()
}

/// Takes a certificate for any purpose; what it is for is judged by itself.
pub(crate) struct AnyPurpose;

impl ExtendedKeyUsageValidator for AnyPurpose {
    fn validate(&self, _: KeyPurposeIdIter) -> Result<(), webpki::Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_nobody_trusts_is_still_read() {
        let port = tls::test::server("a.test", false, b"");
        let Reading::Found(own) = read("127.0.0.1", port) else {
            panic!("no certificate");
        };
        assert_eq!((own.trusted, own.issuer), (false, None));
        assert_eq!(own.subject, "rcgen self signed cert");
    }

    #[test]
    fn a_chain_leads_only_to_its_own_root() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let root = |name: &str| {
            let mut params = CertificateParams::new(vec![name.into()]).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let key = KeyPair::generate().unwrap();
            let own = params.self_signed(&key).unwrap();
            (own.der().to_vec(), Issuer::new(params, key))
        };
        let ((root, issuer), (other, _)) = (root("root.test"), root("other.test"));
        let key = KeyPair::generate().unwrap();
        let own = CertificateParams::new(vec!["a.test".into()]).unwrap();
        let own = own.signed_by(&key, &issuer).unwrap().der().to_vec();
        let holds = |root: &[u8], at| {
            let root = CertificateDer::from(root);
            let root = webpki::anchor_from_trusted_cert(&root).unwrap();
            leads_to(&[root], &[&own], at, AnyPurpose)
        };
        let now = 1_800_000_000;
        assert!(holds(&root, now));
        assert!(!holds(&other, now));
        assert!(!holds(&root, 0));
        assert!(is_for(&own, "a.test"));
        assert!(!is_for(&own, "b.test"));
    }
}
