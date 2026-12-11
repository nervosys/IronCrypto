//! Whole handshakes, client and server both this provider, in memory.
//!
//! The unit tests check each piece against its specification: the hybrid
//! groups' wire order against RFC 10024, the signers against the verifiers.
//! None of that shows the pieces work together inside rustls, which is what
//! these do. A handshake that completes and then carries application data both
//! ways means both sides derived the same keys from the same secret.
//!
//! Agreement with itself is all a handshake test can show. It cannot catch an
//! order that is wrong on both sides alike; the order tests in `hybrid_kx`
//! exist for that, and `openssl_interop.rs` runs the same handshakes against
//! OpenSSL.
//!
//! The certificates are issued here, with `ic_pkix`, by a throwaway P-256 root
//! whose key lives for one test run.

use std::io::{Read, Write};
use std::sync::Arc;

use ic_core::traits::SignatureScheme as _;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

type MlKem1024 = ic_mlkem::MlKem1024;
type MlKem768 = ic_mlkem::MlKem768;

// RFC 10024 section 7, written out rather than read from the groups.
const SECP384R1_MLKEM1024: u16 = 0x11ed;
#[cfg(not(ic_approved_only))]
const X25519_MLKEM768: u16 = 0x11ec;
const SECP256R1_MLKEM768: u16 = 0x11eb;

/// A root, a leaf it issued for `localhost`, and the leaf's key.
struct Pki {
    root: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    leaf_key: PrivateKeyDer<'static>,
}

/// The curve of the leaf's key.
#[derive(Clone, Copy, Debug)]
enum Leaf {
    P256,
    P384,
    P521,
}

fn rng() -> ic_drbg::Rng {
    ic_drbg::Rng::from_os().expect("os randomness")
}

/// A P-256 scalar and its public point.
fn p256_key() -> ([u8; 32], [u8; 65]) {
    let mut rng = rng();
    loop {
        let mut sk = [0u8; 32];
        rng.fill(&mut sk).unwrap();
        let mut pk = [0u8; 65];
        if ic_ec::p256::EcdsaP256Sha256::public_key(&sk, &mut pk).is_ok() {
            return (sk, pk);
        }
    }
}

/// A P-384 scalar and its public point.
fn p384_key() -> ([u8; 48], [u8; 97]) {
    let mut rng = rng();
    loop {
        let mut sk = [0u8; 48];
        rng.fill(&mut sk).unwrap();
        let mut pk = [0u8; 97];
        if ic_ec::p384::EcdsaP384Sha384::public_key(&sk, &mut pk).is_ok() {
            return (sk, pk);
        }
    }
}

/// A P-521 scalar and its public point. The top byte holds one bit.
fn p521_key() -> ([u8; 66], [u8; 133]) {
    let mut rng = rng();
    loop {
        let mut sk = [0u8; 66];
        rng.fill(&mut sk).unwrap();
        sk[0] &= 0x01;
        let mut pk = [0u8; 133];
        if ic_ec::p521::EcdsaP521Sha512::public_key(&sk, &mut pk).is_ok() {
            return (sk, pk);
        }
    }
}

fn spki(algorithm: ic_pkix::KeyAlgorithm, point: &[u8]) -> Vec<u8> {
    let mut der = vec![0u8; 256];
    let n = ic_pkix::PublicKeyInfo::Ec { algorithm, point }
        .to_der(&mut der)
        .unwrap();
    der.truncate(n);
    der
}

fn pkcs8(algorithm: ic_pkix::KeyAlgorithm, scalar: &[u8], point: &[u8]) -> PrivateKeyDer<'static> {
    let mut der = vec![0u8; 512];
    let n = ic_pkix::PrivateKeyInfo::Ec {
        algorithm,
        private_key: scalar,
        public_key: Some(point),
    }
    .to_der(&mut der)
    .unwrap();
    der.truncate(n);
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
}

/// Sign `params` with the root's P-256 key.
fn issue(params: &ic_pkix::cert::CertificateParams, root_sk: &[u8; 32]) -> CertificateDer<'static> {
    let algorithm = ic_pkix::cert::SignatureAlgorithm::EcdsaP256Sha256;
    let mut tbs = vec![0u8; 2048];
    let n = ic_pkix::cert::write_tbs_certificate(params, algorithm, &mut tbs).unwrap();
    tbs.truncate(n);
    let mut sig = [0u8; 64];
    ic_ec::p256::EcdsaP256Sha256::sign(root_sk, &tbs, &mut sig).unwrap();
    let mut cert = vec![0u8; 2048];
    let n = ic_pkix::cert::write_certificate(&tbs, algorithm, &sig, &mut cert).unwrap();
    cert.truncate(n);
    CertificateDer::from(cert)
}

fn pki(leaf: Leaf) -> Pki {
    use ic_pkix::cert::{BasicConstraints, CertificateParams, ExtendedKeyUsage, KeyUsage};

    let (root_sk, root_pk) = p256_key();
    let root_spki = spki(ic_pkix::KeyAlgorithm::EcP256, &root_pk);
    // Valid from 2023 to 2096, so the clock is never the reason a test fails.
    let root = issue(
        &CertificateParams {
            serial: &[0x01, 0x23],
            issuer_common_name: "ic-rustls test root",
            subject_common_name: "ic-rustls test root",
            not_before: 1_700_000_000,
            not_after: 4_000_000_000,
            subject_public_key_info: &root_spki,
            basic_constraints: BasicConstraints::Ca { path_len: Some(0) },
            key_usage: KeyUsage::KEY_CERT_SIGN | KeyUsage::DIGITAL_SIGNATURE,
            extended_key_usage: &[],
            subject_alt_names: &[],
            subject_key_id: Some(&[0x11; 20]),
            authority_key_id: Some(&[0x11; 20]),
        },
        &root_sk,
    );

    let (leaf_spki, leaf_key) = match leaf {
        Leaf::P256 => {
            let (sk, pk) = p256_key();
            (
                spki(ic_pkix::KeyAlgorithm::EcP256, &pk),
                pkcs8(ic_pkix::KeyAlgorithm::EcP256, &sk, &pk),
            )
        }
        Leaf::P384 => {
            let (sk, pk) = p384_key();
            (
                spki(ic_pkix::KeyAlgorithm::EcP384, &pk),
                pkcs8(ic_pkix::KeyAlgorithm::EcP384, &sk, &pk),
            )
        }
        Leaf::P521 => {
            let (sk, pk) = p521_key();
            (
                spki(ic_pkix::KeyAlgorithm::EcP521, &pk),
                pkcs8(ic_pkix::KeyAlgorithm::EcP521, &sk, &pk),
            )
        }
    };
    let leaf = issue(
        &CertificateParams {
            serial: &[0x45, 0x67],
            issuer_common_name: "ic-rustls test root",
            subject_common_name: "localhost",
            not_before: 1_700_000_000,
            not_after: 4_000_000_000,
            subject_public_key_info: &leaf_spki,
            basic_constraints: BasicConstraints::EndEntity,
            key_usage: KeyUsage::DIGITAL_SIGNATURE,
            extended_key_usage: &[ExtendedKeyUsage::ServerAuth],
            subject_alt_names: &[ic_pkix::cert::SubjectAltName::Dns("localhost")],
            subject_key_id: Some(&[0x22; 20]),
            authority_key_id: Some(&[0x11; 20]),
        },
        &root_sk,
    );
    Pki {
        root,
        leaf,
        leaf_key,
    }
}

fn client_config(provider: Arc<CryptoProvider>, pki: &Pki) -> Arc<ClientConfig> {
    client_config_with(provider, pki, rustls::DEFAULT_VERSIONS)
}

fn client_config_with(
    provider: Arc<CryptoProvider>,
    pki: &Pki,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(pki.root.clone()).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn server_config(provider: Arc<CryptoProvider>, pki: &Pki) -> ServerConfig {
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![pki.leaf.clone()], pki.leaf_key.clone_key())
        .unwrap()
}

/// Move everything `from` has to send into `to`, and have `to` process it.
/// Returns whether anything moved.
fn pump<A, B>(
    from: &mut rustls::ConnectionCommon<A>,
    to: &mut rustls::ConnectionCommon<B>,
) -> Result<bool, rustls::Error> {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    let mut rd = &wire[..];
    while !rd.is_empty() {
        to.read_tls(&mut rd).unwrap();
        to.process_new_packets()?;
    }
    Ok(!wire.is_empty())
}

/// Run a handshake to completion and through any post-handshake messages,
/// such as session tickets, then send application data each way.
fn connect(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let mut c = ClientConnection::new(client, ServerName::try_from("localhost").unwrap())?;
    let mut s = ServerConnection::new(server)?;
    for _ in 0..32 {
        let to_server = pump(&mut *c, &mut *s)?;
        let to_client = pump(&mut *s, &mut *c)?;
        if !to_server && !to_client && !c.is_handshaking() && !s.is_handshaking() {
            exchange_data(&mut c, &mut s)?;
            return Ok((c, s));
        }
    }
    panic!("the handshake did not finish in 32 flights");
}

/// Application data, both ways. Only keys both sides agree on carry it.
fn exchange_data(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), rustls::Error> {
    c.writer().write_all(b"ping").unwrap();
    pump(&mut *c, &mut *s)?;
    let mut got = [0u8; 4];
    s.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");

    s.writer().write_all(b"pong").unwrap();
    pump(&mut *s, &mut *c)?;
    c.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"pong");
    Ok(())
}

fn negotiated(c: &ClientConnection, s: &ServerConnection) -> u16 {
    let client = u16::from(c.negotiated_key_exchange_group().unwrap().name());
    let server = u16::from(s.negotiated_key_exchange_group().unwrap().name());
    assert_eq!(client, server, "the two sides name different groups");
    client
}

/// A provider whose only key exchange is `group`, over TLS 1.3.
fn only(group: &'static dyn SupportedKxGroup) -> Arc<CryptoProvider> {
    let mut p = ic_rustls::hybrid_provider::<MlKem1024, MlKem768>();
    p.kx_groups = vec![group];
    Arc::new(p)
}

fn hybrid() -> Arc<CryptoProvider> {
    ic_rustls::arc_hybrid_provider::<MlKem1024, MlKem768>()
}

fn hybrid_preferred() -> Arc<CryptoProvider> {
    ic_rustls::arc_hybrid_preferred_provider::<MlKem1024, MlKem768>()
}

/// Each RFC 10024 group, offered alone by the client, against a server
/// offering all three: the handshake completes on that group, with the real
/// ML-KEM, and carries data.
#[test]
fn each_hybrid_group_completes_a_handshake() {
    let pki = pki(Leaf::P256);
    let server = Arc::new(server_config(hybrid(), &pki));
    let groups: Vec<(&'static dyn SupportedKxGroup, u16)> = vec![
        (
            ic_rustls::secp384r1_mlkem1024::<MlKem1024>(),
            SECP384R1_MLKEM1024,
        ),
        #[cfg(not(ic_approved_only))]
        (ic_rustls::x25519_mlkem768::<MlKem768>(), X25519_MLKEM768),
        (
            ic_rustls::secp256r1_mlkem768::<MlKem768>(),
            SECP256R1_MLKEM768,
        ),
    ];
    for (group, codepoint) in groups {
        let client = client_config(only(group), &pki);
        let (c, s) = connect(client, Arc::clone(&server))
            .unwrap_or_else(|e| panic!("{group:?}: handshake failed: {e}"));
        assert_eq!(negotiated(&c, &s), codepoint, "{group:?}");
        assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    }
}

/// Two hybrid providers settle on the category-5 group, whichever kind each
/// side runs.
#[test]
fn two_hybrid_providers_settle_on_secp384r1_mlkem1024() {
    let pki = pki(Leaf::P256);
    for (client, server) in [
        (hybrid(), hybrid()),
        (hybrid_preferred(), hybrid_preferred()),
        (hybrid(), hybrid_preferred()),
        (hybrid_preferred(), hybrid()),
        (
            hybrid(),
            ic_rustls::arc_post_quantum_provider::<MlKem1024>(),
        ),
    ] {
        let (c, s) = connect(
            client_config(client, &pki),
            Arc::new(server_config(server, &pki)),
        )
        .unwrap();
        assert_eq!(negotiated(&c, &s), SECP384R1_MLKEM1024);
    }
}

/// A client that offers category 5 first still reaches a server that has
/// only a category-3 hybrid, by HelloRetryRequest. The category-5-only
/// provider does not.
#[test]
fn a_category_3_server_is_reached_and_a_category_5_client_can_refuse_it() {
    let pki = pki(Leaf::P256);
    let server = Arc::new(server_config(
        only(ic_rustls::secp256r1_mlkem768::<MlKem768>()),
        &pki,
    ));
    let (c, s) = connect(client_config(hybrid(), &pki), Arc::clone(&server)).unwrap();
    assert_eq!(negotiated(&c, &s), SECP256R1_MLKEM768);

    let refused = connect(
        client_config(ic_rustls::arc_post_quantum_provider::<MlKem1024>(), &pki),
        server,
    );
    assert!(
        refused.is_err(),
        "a category-5-only client accepted category 3"
    );
}

/// The hybrid-preferring and compat providers reach a classical peer; the
/// hybrid-only one and the default refuse that peer.
#[test]
fn only_the_hybrid_preferring_provider_falls_back_to_classical() {
    let pki = pki(Leaf::P256);
    let classical = Arc::new(server_config(ic_rustls::arc_compat_provider(), &pki));

    let (c, s) = connect(
        client_config(hybrid_preferred(), &pki),
        Arc::clone(&classical),
    )
    .unwrap();
    // Which classical group the server picks is the server's policy, not
    // this crate's: rustls up to 0.23.48 took the first group in its own
    // list, 0.23.49 ranks P-384 above X25519 and P-256. Either way it must be
    // one of ours, and classical.
    let classical_groups: Vec<u16> = ic_rustls::classical_kx_groups()
        .iter()
        .map(|g| u16::from(g.name()))
        .collect();
    let group = negotiated(&c, &s);
    assert!(classical_groups.contains(&group), "{group:#06x}");
    let (c, s) = connect(
        client_config(ic_rustls::arc_compat_provider(), &pki),
        Arc::clone(&classical),
    )
    .unwrap();
    let group = negotiated(&c, &s);
    assert!(classical_groups.contains(&group), "{group:#06x}");
    assert_eq!(
        ic_rustls::diagnostics::assess(&c).outcome,
        ic_rustls::diagnostics::Outcome::NotQuantumSafe
    );

    assert!(connect(client_config(hybrid(), &pki), Arc::clone(&classical)).is_err());
    assert!(connect(client_config(ic_rustls::arc_provider(), &pki), classical).is_err());
}

/// The client-side default (owner amendment D5a) reaches a classical-only
/// server, P-384 first, and TLS 1.2 as a last resort, and the diagnostics
/// flag each as not quantum-safe; against a post-quantum server it reaches
/// CNSA 2.0. A server built from the default provider refuses a
/// classical-only client, on TLS 1.3 and on TLS 1.2.
#[test]
fn the_client_default_falls_back_flagged_and_the_server_default_does_not() {
    use ic_rustls::diagnostics::{assess, Outcome};

    let p384 = pki(Leaf::P384);
    let client = || client_config(ic_rustls::arc_client_provider(), &p384);
    let classical = Arc::new(server_config(ic_rustls::arc_compat_provider(), &p384));

    let (c, s) = connect(client(), Arc::clone(&classical)).unwrap();
    assert_eq!(
        negotiated(&c, &s),
        0x0018,
        "P-384 is the first classical group"
    );
    assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    let report = assess(&c);
    assert_eq!(
        report.outcome,
        Outcome::NotQuantumSafe,
        "{}",
        report.to_json()
    );
    assert_eq!(report.quantum_safe(), Some(false));
    assert!(report
        .to_json()
        .contains("\"outcome\":\"not-quantum-safe\""));
    assert!(report
        .findings
        .iter()
        .any(|f| f.negotiated.contains("secp384r1")));

    // TLS 1.2 only on the server: the client's last resort, ECDHE + AES-256-GCM.
    let tls12 = Arc::new(
        ServerConfig::builder_with_provider(ic_rustls::arc_compat_provider())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![p384.leaf.clone()], p384.leaf_key.clone_key())
            .unwrap(),
    );
    let (c, _s) = connect(client(), tls12).unwrap();
    assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
    assert_eq!(
        c.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    );
    let report = assess(&c);
    assert_eq!(report.outcome, Outcome::NotQuantumSafe);
    // The protocol is its own finding, not only the suite's name.
    assert!(report
        .findings
        .iter()
        .any(|f| f.why.contains("does not offer TLS 1.3")));

    // Against the post-quantum default server: CNSA 2.0.
    let pq = Arc::new(server_config(ic_rustls::arc_provider(), &p384));
    let (c, s) = connect(client(), Arc::clone(&pq)).unwrap();
    assert_eq!(negotiated(&c, &s), SECP384R1_MLKEM1024);
    assert_eq!(assess(&c).outcome, Outcome::Cnsa2);

    // The default server refuses a classical-only client, on either version.
    for versions in [
        &[&rustls::version::TLS13][..],
        &[&rustls::version::TLS12][..],
    ] {
        let classical_client =
            client_config_with(ic_rustls::arc_compat_provider(), &p384, versions);
        assert!(connect(classical_client, Arc::clone(&pq)).is_err());
    }
}

/// The default provider against itself reaches the CNSA 2.0 choice on
/// key exchange and cipher suite, and the diagnostics say so; against a
/// server with only X25519MLKEM768 and ChaCha20-Poly1305 it falls back, and
/// the diagnostics say what, why, and what the peer can enable. A P-256
/// certificate is accepted, and reported.
#[cfg(not(ic_approved_only))]
#[test]
fn the_default_provider_reaches_cnsa_and_reports_each_fallback() {
    use ic_rustls::diagnostics::{assess, Outcome};

    let p384 = pki(Leaf::P384);
    let default = || ic_rustls::arc_provider();
    let (c, s) = connect(
        client_config(default(), &p384),
        Arc::new(server_config(default(), &p384)),
    )
    .unwrap();
    assert_eq!(negotiated(&c, &s), SECP384R1_MLKEM1024);
    let report = assess(&c);
    assert_eq!(report.outcome, Outcome::Cnsa2, "{}", report.to_json());
    assert_eq!(report.peer_key, Some("p384"));
    assert!(report.findings.is_empty());
    // The server saw no client certificate, which is not a shortfall.
    let server_report = assess(&s);
    assert_eq!(server_report.outcome, Outcome::Cnsa2);
    assert_eq!(server_report.peer_key, None);
    assert!(report.to_json().contains("\"outcome\":\"cnsa-2.0\""));

    // A server with only the category 3 hybrid and ChaCha20-Poly1305.
    let mut narrow = ic_rustls::provider();
    narrow.kx_groups = vec![ic_rustls::x25519_mlkem768::<MlKem768>()];
    narrow
        .cipher_suites
        .retain(|s| s.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    let p256 = pki(Leaf::P256);
    let (c, s) = connect(
        client_config(default(), &p256),
        Arc::new(server_config(Arc::new(narrow), &p256)),
    )
    .unwrap();
    assert_eq!(negotiated(&c, &s), X25519_MLKEM768);
    let report = assess(&c);
    assert_eq!(report.outcome, Outcome::PqFallback);
    assert_eq!(report.findings.len(), 3, "{}", report.to_json());
    let json = report.to_json();
    for evidence in [
        "\"outcome\":\"pq-fallback\"",
        "X25519MLKEM768",
        "did not offer SecP384r1MLKEM1024",
        "The peer can enable SecP384r1MLKEM1024",
        "TLS13_CHACHA20_POLY1305_SHA256",
        "\"algorithm\":\"p256\"",
    ] {
        assert!(json.contains(evidence), "{evidence}: {json}");
    }
}

/// A P-521 leaf authenticates the server with ecdsa_secp521r1_sha512
/// (0x0603), over TLS 1.3 and over TLS 1.2. The leaf's key signs under no
/// other scheme, so the handshake completing is that scheme working on both
/// sides; and a client that does not verify 0x0603 cannot complete it.
#[test]
fn a_p521_certificate_authenticates_the_server() {
    let pki = pki(Leaf::P521);
    let server = Arc::new(server_config(ic_rustls::arc_compat_provider(), &pki));
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let client = client_config_with(ic_rustls::arc_compat_provider(), &pki, &[version]);
        let (c, _) = connect(client, Arc::clone(&server))
            .unwrap_or_else(|e| panic!("{:?}: {e}", version.version));
        assert_eq!(c.protocol_version(), Some(version.version));
    }

    // The same client without 0x0603 among the handshake schemes. The chain
    // still verifies -- the root signs with P-256 -- so only the handshake
    // signature is left without a verifier.
    let mut without = ic_rustls::compat_provider();
    let mapping: Vec<_> = ic_rustls::SUPPORTED_SIG_ALGS
        .mapping
        .iter()
        .filter(|(scheme, _)| *scheme != rustls::SignatureScheme::ECDSA_NISTP521_SHA512)
        .copied()
        .collect();
    assert_eq!(
        mapping.len() + 1,
        ic_rustls::SUPPORTED_SIG_ALGS.mapping.len()
    );
    without.signature_verification_algorithms = rustls::crypto::WebPkiSupportedAlgorithms {
        all: ic_rustls::SUPPORTED_SIG_ALGS.all,
        mapping: Box::leak(mapping.into_boxed_slice()),
    };
    assert!(connect(client_config(Arc::new(without), &pki), server).is_err());
}

/// A server with this crate's ticketer and no session cache resumes from its
/// own tickets, over TLS 1.3 and over TLS 1.2. A server holding other ticket
/// keys cannot open them and falls back to a full handshake.
#[test]
fn sessions_resume_from_this_crates_tickets() {
    use rustls::HandshakeKind;

    let pki = pki(Leaf::P256);
    let ticketing_server = || {
        let mut config = server_config(ic_rustls::arc_compat_provider(), &pki);
        config.ticketer = ic_rustls::ticketer::Ticketer::new().unwrap();
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        Arc::new(config)
    };
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let server = ticketing_server();
        let client = client_config_with(ic_rustls::arc_compat_provider(), &pki, &[version]);

        // A full handshake may or may not take a HelloRetryRequest: rustls
        // 0.23.49 servers prefer P-384 over the X25519 share the compat
        // client sends first. Either is a handshake without the ticket.
        let (c, _) = connect(Arc::clone(&client), Arc::clone(&server)).unwrap();
        assert_ne!(c.handshake_kind(), Some(HandshakeKind::Resumed));
        assert!(c.handshake_kind().is_some());
        let (c, _) = connect(Arc::clone(&client), Arc::clone(&server)).unwrap();
        assert_eq!(
            c.handshake_kind(),
            Some(HandshakeKind::Resumed),
            "{:?}: the ticket was not accepted",
            version.version
        );

        let (c, _) = connect(client, ticketing_server()).unwrap();
        assert_ne!(
            c.handshake_kind(),
            Some(HandshakeKind::Resumed),
            "{:?}: another server's keys opened the ticket",
            version.version
        );
    }
}

/// Resumption over a hybrid handshake: the resumed session runs the hybrid
/// group again (psk_dhe_ke), so the ticket does not stand in for it.
#[test]
fn a_resumed_hybrid_session_runs_the_hybrid_group_again() {
    use rustls::HandshakeKind;

    let pki = pki(Leaf::P256);
    let mut server = server_config(hybrid(), &pki);
    server.ticketer = ic_rustls::ticketer::Ticketer::new().unwrap();
    let server = Arc::new(server);
    let client = client_config(hybrid(), &pki);
    connect(Arc::clone(&client), Arc::clone(&server)).unwrap();
    let (c, s) = connect(client, server).unwrap();
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(negotiated(&c, &s), SECP384R1_MLKEM1024);
}
