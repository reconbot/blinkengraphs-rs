use crate::tcp::Line;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{
    io::{ErrorKind, Read, Write},
    sync::{Arc, LazyLock},
};

static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(aws_lc_rs::default_provider()));

pub fn algorithms() -> WebPkiSupportedAlgorithms {
    PROVIDER.signature_verification_algorithms
}

/// The computer's own trust store, and Mozilla's: Windows has only the roots it has met so far,
/// and fetches the rest as its own programs need them.
/// https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-trust
pub static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    Arc::new(roots)
});

/// Accepts any certificate, for when the question is what a server shows and not whether to trust
/// it. Nothing private is ever sent over it.
#[derive(Debug)]
struct Any;

impl ServerCertVerifier for Any {
    fn verify_server_cert(
        &self,
        _: &CertificateDer,
        _: &[CertificateDer],
        _: &ServerName,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algorithms().supported_schemes()
    }
}

/// Whom a connection is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Only a server whose certificate a browser would take.
    Checked,
    Any,
}

fn config(trust: Trust) -> Arc<ClientConfig> {
    static BOTH: LazyLock<[Arc<ClientConfig>; 2]> = LazyLock::new(|| {
        let start = || {
            ClientConfig::builder_with_provider(PROVIDER.clone())
                .with_safe_default_protocol_versions()
                .expect("the provider supports TLS 1.2 and 1.3")
        };
        let checked = start().with_root_certificates(ROOTS.clone());
        let any = start()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Any));
        [
            checked.with_no_client_auth().into(),
            any.with_no_client_auth().into(),
        ]
    });
    BOTH[trust as usize].clone()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    BadCertificate,
    /// It doesn't speak TLS, or gave up on it.
    Refused,
    Silent,
}

pub type Secured<S = Line> = StreamOwned<ClientConnection, S>;

/// Starts TLS on a connection, and finishes the handshake.
pub fn secure<S: Read + Write>(mut line: S, host: &str, trust: Trust) -> Result<Secured<S>, Fault> {
    let name = ServerName::try_from(host.to_string()).map_err(|_| Fault::Refused)?;
    let mut session = ClientConnection::new(config(trust), name).map_err(|_| Fault::Refused)?;
    while session.is_handshaking() {
        session.complete_io(&mut line).map_err(|e| match e.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => Fault::Silent,
            _ => {
                let why = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
                match why {
                    Some(rustls::Error::InvalidCertificate(_)) => Fault::BadCertificate,
                    _ => Fault::Refused,
                }
            }
        })?;
    }
    Ok(StreamOwned::new(session, line))
}

#[cfg(test)]
pub mod test {
    use super::*;
    use rustls::{ServerConfig, ServerConnection};
    use std::{net::TcpListener, thread};

    /// A server on this computer for `name`, with a certificate nobody trusts. It answers each
    /// connection with `says` after the first thing it reads, or before when `first`.
    pub fn server(name: &str, first: bool, says: &'static [u8]) -> u16 {
        let own = rcgen::generate_simple_self_signed([name.to_string()]).unwrap();
        let key = own.signing_key.serialize_der().try_into().unwrap();
        let config = ServerConfig::builder_with_provider(PROVIDER.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![own.cert.der().clone()], key);
        let config = Arc::new(config.unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for line in listener.incoming() {
                let session = ServerConnection::new(config.clone()).unwrap();
                let mut line = StreamOwned::new(session, line.unwrap());
                if !first && !matches!(line.read(&mut [0; 4096]), Ok(1..)) {
                    continue;
                }
                let _ = line.write_all(says);
                line.conn.send_close_notify();
                let _ = line.flush();
            }
        });
        port
    }
}
