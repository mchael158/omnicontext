//! Mutual TLS 1.3 with rustls, restricted to the hybrid `X25519MLKEM768` group.
//!
//! This module is the transport edge that the rest of the crate assumes: it
//! establishes the session key that [`AeadKey`] needs and the peer identity that
//! [`TransportAuth`] turns into an [`AuthenticatedPrincipal`]. It contains no
//! cryptography of its own. Key exchange, certificates and the exporter are
//! rustls with the aws-lc-rs provider.
//!
//! The helpers work on rustls connection state and are independent of any async
//! runtime. With `tokio-rustls`, pass `stream.get_ref().1`.
//!
//! 1. [`server_config`] and [`client_config`] build TLS 1.3-only configurations
//!    whose only key-exchange group is `X25519MLKEM768`. The server requires a
//!    client certificate chaining to the roots it is given. The client accepts
//!    exactly one pinned server certificate ([`PinnedServerCertVerifier`]).
//! 2. After the handshake, [`require_hybrid`] checks the negotiated group. With
//!    the configurations above nothing else can be negotiated; the check guards
//!    configurations built elsewhere.
//! 3. [`authenticate_peer`] passes the peer's end-entity certificate (DER) to a
//!    [`TransportAuth`] verifier, which maps it to a subject and scopes.
//! 4. [`export_session_key`] derives an [`AeadKey`] from the session with the TLS
//!    exporter (RFC 5705 / RFC 8446 section 7.5). Both peers get the same key for
//!    the same label and context. It is not a second key exchange.
//!
//! In TLS 1.3 the client finishes the handshake before the server has verified
//! the client certificate. A client that must know it was accepted needs an
//! application-level confirmation from the server (the `mcp_server` example
//! sends one byte).
//!
//! ```
//! use omnicontext::tls::{self, HYBRID_GROUP};
//!
//! let provider = tls::hybrid_provider();
//! let groups: Vec<_> = provider.kx_groups.iter().map(|group| group.name()).collect();
//! assert_eq!(groups, [HYBRID_GROUP]);
//! ```

use std::sync::Arc;

use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider,
        WebPkiSupportedAlgorithms,
    },
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::WebPkiClientVerifier,
    version::TLS13,
    ClientConfig, CommonState, ConnectionCommon, DigitallySignedStruct, NamedGroup, RootCertStore,
    ServerConfig, SignatureScheme,
};
use zeroize::Zeroize;

use crate::{
    crypto::AeadKey,
    mcp::{AuthenticatedPrincipal, AuthenticationError, TransportAuth},
};

/// The rustls version this module is built against, re-exported so callers can
/// name its types without a separate, possibly mismatched, dependency.
pub use rustls;

/// The only key-exchange group the configurations in this module offer or accept.
pub const HYBRID_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// Why a TLS step failed.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// rustls refused the configuration, the handshake, or the exporter call.
    #[error("rustls: {0}")]
    Rustls(#[from] rustls::Error),
    /// The handshake finished with a group other than [`HYBRID_GROUP`], or none.
    #[error("TLS negotiated {negotiated:?} instead of X25519MLKEM768")]
    KeyExchange {
        /// The negotiated group, if the handshake got that far.
        negotiated: Option<NamedGroup>,
    },
    /// The peer presented no certificate.
    #[error("peer presented no certificate")]
    NoPeerCertificate,
    /// The peer certificate did not map to a principal.
    #[error("peer certificate was not accepted: {0}")]
    Authentication(#[from] AuthenticationError),
}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, TlsError>;

/// The aws-lc-rs provider with [`HYBRID_GROUP`] as its only key-exchange group.
///
/// Every configuration built from it refuses peers that cannot do the hybrid
/// exchange. Cipher suites and signature algorithms are the provider defaults.
pub fn hybrid_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// Server configuration: TLS 1.3, [`HYBRID_GROUP`] only, client certificate required.
///
/// A client certificate must chain to one of `client_roots`. Which subject and
/// scopes that certificate carries is decided afterwards by [`authenticate_peer`].
pub fn server_config(
    certificate_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    client_roots: RootCertStore,
) -> Result<ServerConfig> {
    let provider = hybrid_provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .map_err(|error| rustls::Error::General(error.to_string()))?;
    Ok(ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificate_chain, private_key)?)
}

/// Client configuration: TLS 1.3, [`HYBRID_GROUP`] only, pinned server certificate,
/// client certificate presented.
///
/// The server is accepted only if its end-entity certificate is byte-for-byte
/// `pinned_server_certificate`; see [`PinnedServerCertVerifier`].
pub fn client_config(
    pinned_server_certificate: CertificateDer<'static>,
    certificate_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<ClientConfig> {
    let provider = hybrid_provider();
    let verifier = Arc::new(PinnedServerCertVerifier::new(
        pinned_server_certificate,
        &provider,
    ));
    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(certificate_chain, private_key)?)
}

/// Accepts exactly one server certificate.
///
/// The end-entity certificate must equal the pinned DER. Chain, name, validity
/// period and revocation are not checked: the pin replaces them, so rotating the
/// server certificate means distributing a new pin. Handshake signatures are
/// still verified against the presented certificate.
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    expected: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedServerCertVerifier {
    /// Pins `expected`, verifying handshake signatures with `provider`'s algorithms.
    pub fn new(expected: CertificateDer<'static>, provider: &CryptoProvider) -> Self {
        Self {
            expected,
            algorithms: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match the pinned certificate".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Fails unless the handshake negotiated [`HYBRID_GROUP`].
pub fn require_hybrid(state: &CommonState) -> Result<()> {
    let negotiated = state
        .negotiated_key_exchange_group()
        .map(|group| group.name());
    match negotiated {
        Some(HYBRID_GROUP) => Ok(()),
        negotiated => Err(TlsError::KeyExchange { negotiated }),
    }
}

/// The peer's end-entity certificate, DER.
pub fn peer_certificate(state: &CommonState) -> Result<&[u8]> {
    state
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|certificate| certificate.as_ref())
        .ok_or(TlsError::NoPeerCertificate)
}

/// Issues a principal for the peer's end-entity certificate.
///
/// rustls has already verified the chain and the handshake signature; `auth`
/// decides which subject and scopes that certificate stands for.
pub fn authenticate_peer<F>(
    auth: &TransportAuth<F>,
    state: &CommonState,
) -> Result<AuthenticatedPrincipal>
where
    F: Fn(&[u8]) -> std::result::Result<(String, Vec<String>), AuthenticationError>,
{
    Ok(auth.authenticate(peer_certificate(state)?)?)
}

/// Derives a 256-bit [`AeadKey`] from the session with the TLS exporter.
///
/// Both peers obtain the same key for the same `label` and `context`. Use a label
/// specific to the application and purpose, so that keys for different uses are
/// independent. Fails before the handshake is complete. Call [`require_hybrid`]
/// first if the configuration was not built by this module.
pub fn export_session_key<Data>(
    connection: &ConnectionCommon<Data>,
    label: &[u8],
    context: Option<&[u8]>,
) -> Result<AeadKey> {
    let mut bytes = [0u8; 32];
    let exported = connection
        .export_keying_material(&mut bytes, label, context)
        .map(|_| ());
    let key = exported.map(|()| AeadKey::from_bytes(bytes));
    bytes.zeroize();
    Ok(key?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ReplayGuard;
    use rustls::{pki_types::PrivatePkcs8KeyDer, ClientConnection, ServerConnection};

    const LABEL: &[u8] = b"omnicontext tls test";

    struct Pki {
        ca_cert: rcgen::Certificate,
        ca_key: rcgen::KeyPair,
    }

    struct Identity {
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    }

    impl Pki {
        fn new() -> Self {
            let ca_key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["Test CA".into()]).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_cert = params.self_signed(&ca_key).unwrap();
            Self { ca_cert, ca_key }
        }

        fn issue(&self, name: &str, usage: rcgen::ExtendedKeyUsagePurpose) -> Identity {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
            params.extended_key_usages = vec![usage];
            let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key).unwrap();
            Identity {
                cert: cert.der().clone(),
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            }
        }

        fn roots(&self) -> RootCertStore {
            let mut roots = RootCertStore::empty();
            roots.add(self.ca_cert.der().clone()).unwrap();
            roots
        }
    }

    fn server(pki: &Pki) -> (ServerConfig, CertificateDer<'static>) {
        let id = pki.issue("localhost", rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let cert = id.cert.clone();
        (
            server_config(vec![id.cert], id.key, pki.roots()).unwrap(),
            cert,
        )
    }

    fn client_identity(pki: &Pki) -> Identity {
        pki.issue("alice", rcgen::ExtendedKeyUsagePurpose::ClientAuth)
    }

    /// Moves every pending TLS record from `from` to `to`.
    fn pump<A, B>(
        from: &mut ConnectionCommon<A>,
        to: &mut ConnectionCommon<B>,
    ) -> std::result::Result<(), rustls::Error> {
        let mut buffer = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut buffer).unwrap();
        }
        let mut slice = buffer.as_slice();
        while !slice.is_empty() {
            to.read_tls(&mut slice).unwrap();
            to.process_new_packets()?;
        }
        Ok(())
    }

    /// Runs the handshake in memory. Returns the first error from either side.
    fn handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> std::result::Result<(), rustls::Error> {
        for _ in 0..10 {
            pump(client, server)?;
            pump(server, client)?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        Err(rustls::Error::General("handshake did not finish".into()))
    }

    fn connect(
        server_config: ServerConfig,
        client_config: ClientConfig,
    ) -> (
        ClientConnection,
        ServerConnection,
        std::result::Result<(), rustls::Error>,
    ) {
        let mut client = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        let result = handshake(&mut client, &mut server);
        (client, server, result)
    }

    #[test]
    fn mutual_handshake_negotiates_hybrid_and_shares_exported_key() {
        let pki = Pki::new();
        let (config, server_cert) = server(&pki);
        let alice = client_identity(&pki);
        let alice_der = alice.cert.as_ref().to_vec();
        let (client, server, result) = connect(
            config,
            client_config(server_cert, vec![alice.cert], alice.key).unwrap(),
        );
        result.expect("handshake");

        require_hybrid(&client).expect("client negotiated hybrid");
        require_hybrid(&server).expect("server negotiated hybrid");

        let auth = TransportAuth::new(move |der: &[u8]| {
            if der == alice_der.as_slice() {
                Ok(("alice".to_owned(), vec!["tools.echo".to_owned()]))
            } else {
                Err(AuthenticationError::Rejected)
            }
        });
        let principal = authenticate_peer(&auth, &server).expect("peer principal");
        assert_eq!(principal.subject(), "alice");
        assert!(principal.has_scope("tools.echo"));

        let server_key = export_session_key(&server, LABEL, Some(b"v1")).unwrap();
        let client_key = export_session_key(&client, LABEL, Some(b"v1")).unwrap();
        let envelope = server_key.seal(b"result", b"aad").unwrap();
        let guard = ReplayGuard::new(4);
        assert_eq!(
            &client_key.open_once(&envelope, b"aad", &guard).unwrap()[..],
            b"result"
        );

        let other_context = export_session_key(&client, LABEL, Some(b"v2")).unwrap();
        assert!(other_context
            .open_without_replay(&envelope, b"aad")
            .is_err());
    }

    #[test]
    fn client_rejects_server_certificate_other_than_the_pin() {
        let pki = Pki::new();
        let (config, _) = server(&pki);
        let (_, wrong_pin) = server(&pki);
        let alice = client_identity(&pki);
        let (_, _, result) = connect(
            config,
            client_config(wrong_pin, vec![alice.cert], alice.key).unwrap(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn server_rejects_client_certificate_from_another_ca() {
        let pki = Pki::new();
        let (config, server_cert) = server(&pki);
        let foreign = client_identity(&Pki::new());
        let (_, server, result) = connect(
            config,
            client_config(server_cert, vec![foreign.cert], foreign.key).unwrap(),
        );
        assert!(result.is_err());
        assert!(matches!(
            peer_certificate(&server),
            Err(TlsError::NoPeerCertificate)
        ));
    }

    #[test]
    fn server_refuses_a_client_without_the_hybrid_group() {
        let pki = Pki::new();
        let (config, server_cert) = server(&pki);
        let alice = client_identity(&pki);
        let mut classical = aws_lc_rs::default_provider();
        classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let classical = Arc::new(classical);
        let client = ClientConfig::builder_with_provider(Arc::clone(&classical))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedServerCertVerifier::new(
                server_cert,
                &classical,
            )))
            .with_client_auth_cert(vec![alice.cert], alice.key)
            .unwrap();
        let (_, _, result) = connect(config, client);
        assert!(result.is_err());
    }

    #[test]
    fn exporter_and_hybrid_check_fail_before_the_handshake() {
        let pki = Pki::new();
        let (config, _) = server(&pki);
        let server = ServerConnection::new(Arc::new(config)).unwrap();
        assert!(matches!(
            export_session_key(&server, LABEL, None),
            Err(TlsError::Rustls(_))
        ));
        assert!(matches!(
            require_hybrid(&server),
            Err(TlsError::KeyExchange { negotiated: None })
        ));
    }
}
