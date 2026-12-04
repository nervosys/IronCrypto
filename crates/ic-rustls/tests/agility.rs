//! Disabled assumptions are honoured outside FIPS mode.
//!
//! `ic_fips::disable_assumption` is process-global and one-way, so this file
//! is a process of its own and has one test. The module is never initialized:
//! nothing here runs under the FIPS module, which is the case
//! `ic_fips::check` cannot serve and `ic_fips::assumption_allowed` must.

use ic_core::traits::SignatureScheme as _;
use ic_fips::{assumption_allowed, check_assumptions, disable_assumption, Assumption};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, SignatureScheme};

const SECP384R1_MLKEM1024: u16 = 0x11ed;

fn groups(p: &CryptoProvider) -> Vec<u16> {
    p.kx_groups.iter().map(|g| u16::from(g.name())).collect()
}

fn suites(p: &CryptoProvider) -> Vec<String> {
    p.cipher_suites
        .iter()
        .map(|s| format!("{:?}", s.suite()))
        .collect()
}

/// A P-384 signing key through the provider, and the verifier the provider
/// maps ECDSA P-384 to.
fn p384_sign_and_verify(p: &CryptoProvider) -> (Result<Vec<u8>, rustls::Error>, bool) {
    let scalar = [0x2au8; 48];
    let mut public = [0u8; 97];
    ic_ec::p384::EcdsaP384Sha384::public_key(&scalar, &mut public).unwrap();
    let mut der = [0u8; 200];
    let n = ic_pkix::PrivateKeyInfo::Ec {
        algorithm: ic_pkix::KeyAlgorithm::EcP384,
        private_key: &scalar,
        public_key: None,
    }
    .to_der(&mut der)
    .unwrap();
    let key = p
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            der[..n].to_vec(),
        )))
        .unwrap();
    let signer = key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
        .unwrap();
    let signed = signer.sign(b"handshake");

    // Verified with a signature made directly, so the verifier is tested
    // whatever the signer did.
    let mut fixed = [0u8; 96];
    ic_ec::p384::EcdsaP384Sha384::sign(&scalar, b"handshake", &mut fixed).unwrap();
    let mut sig = [0u8; 104];
    let len = ic_pkix::ecdsa_signature::to_der(&fixed, &mut sig).unwrap();
    let (_, verifiers) = p
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(s, _)| *s == SignatureScheme::ECDSA_NISTP384_SHA384)
        .unwrap();
    let verified = verifiers[0]
        .verify_signature(&public, b"handshake", &sig[..len])
        .is_ok();
    (signed, verified)
}

#[test]
fn a_disabled_assumption_is_honoured_without_the_fips_module() {
    assert!(!matches!(ic_fips::state(), ic_fips::State::Operational(_)));
    assert!(assumption_allowed("ml-kem-1024"));
    assert!(assumption_allowed("mldsa87-ecdsa-p384-sha512"));
    // Unknown is refused, not waved through.
    assert!(!assumption_allowed("no-such-algorithm"));
    assert_eq!(
        check_assumptions("no-such-algorithm").unwrap_err().kind(),
        ic_core::ErrorKind::Unsupported
    );

    // Built before the switch: the hybrid group is there and starts.
    let before = ic_rustls::post_quantum_provider::<ic_mlkem::MlKem1024>();
    assert_eq!(groups(&before), [SECP384R1_MLKEM1024]);
    before.kx_groups[0].start().unwrap();
    let cnsa_before = ic_rustls::cnsa2_provider::<ic_mlkem::MlKem1024>();
    assert_eq!(groups(&cnsa_before), [SECP384R1_MLKEM1024]);
    let default_before = ic_rustls::provider();
    assert_eq!(groups(&default_before)[0], SECP384R1_MLKEM1024);

    disable_assumption(Assumption::ModuleLwe);

    // The query answers outside FIPS mode, and a hybrid goes with its
    // lattice half.
    assert!(!assumption_allowed("ml-kem-1024"));
    assert!(!assumption_allowed("mlkem1024-p384"));
    assert!(!assumption_allowed("mldsa87-ecdsa-p384-sha512"));
    assert_eq!(
        check_assumptions("ml-kem-1024").unwrap_err().kind(),
        ic_core::ErrorKind::AssumptionDisabled
    );
    assert!(assumption_allowed("ecdh-p384"));
    assert!(assumption_allowed("aes-256-gcm"));

    // Built after: no hybrid group is offered by any provider.
    let pq = ic_rustls::post_quantum_provider::<ic_mlkem::MlKem1024>();
    assert!(groups(&pq).is_empty(), "{:?}", groups(&pq));
    let cnsa = ic_rustls::cnsa2_provider::<ic_mlkem::MlKem1024>();
    assert!(groups(&cnsa).is_empty(), "{:?}", groups(&cnsa));
    let preferred =
        ic_rustls::hybrid_preferred_provider::<ic_mlkem::MlKem1024, ic_mlkem::MlKem768>();
    let classical: Vec<u16> = ic_rustls::classical_kx_groups()
        .iter()
        .map(|g| u16::from(g.name()))
        .collect();
    assert_eq!(groups(&preferred), classical);
    // The default offers hybrids only, so it is left with no group at all,
    // rather than falling back to a classical one.
    assert!(groups(&ic_rustls::provider()).is_empty());
    assert!(default_before.kx_groups[0].start().is_err());
    // And one built before refuses to start it, rather than fall back.
    assert!(before.kx_groups[0].start().is_err());
    assert!(cnsa_before.kx_groups[0]
        .start_and_complete(&[0u8; 97 + 1568])
        .is_err());
    // The classical groups and the suites are untouched.
    let p = ic_rustls::compat_provider();
    assert_eq!(groups(&p), classical);
    assert!(suites(&p).contains(&"TLS13_AES_256_GCM_SHA384".to_string()));
    let (signed, verified) = p384_sign_and_verify(&p);
    assert!(signed.is_ok() && verified);

    // Now the curves: ECDH and ECDSA go, and with them every remaining group,
    // the signing key and the verifier -- including in a provider built
    // before.
    disable_assumption(Assumption::EcDiscreteLog);
    let (signed, verified) = p384_sign_and_verify(&p);
    assert!(signed.is_err(), "a disabled curve signed");
    assert!(!verified, "a disabled curve verified");
    assert!(p
        .kx_groups
        .iter()
        .find(|g| g.name() == NamedGroup::secp384r1)
        .unwrap()
        .start()
        .is_err());
    assert!(groups(&ic_rustls::compat_provider()).is_empty());
    // AES is not a curve: the suites stay.
    assert!(suites(&ic_rustls::compat_provider()).contains(&"TLS13_AES_256_GCM_SHA384".to_string()));
    assert!(suites(&ic_rustls::provider()).contains(&"TLS13_AES_256_GCM_SHA384".to_string()));
}
