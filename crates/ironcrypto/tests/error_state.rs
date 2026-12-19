//! Once the module is in its error state, every algorithm refuses.
//!
//! `ic_core::module` holds one flag that cannot be cleared, and every
//! operation that can report an error consults it. That is a property of
//! about a hundred functions in a dozen crates, and a new algorithm that
//! forgot the check would look exactly like one that had it. So the list of
//! what must refuse is not written here: it is the ontology's list of what
//! this build implements, and the test fails for any entry it was not shown
//! refusing.
//!
//! Nothing is exempt. Hash functions and XOFs were, while `Digest::finalize`
//! had no error to return; they refuse on output now, and are held to the
//! same list as everything else.
//!
//! Everything a refusal needs -- keys, signatures, ciphertexts, objects made
//! while the module worked -- is made first. Then the state is entered, once,
//! and never left: this file is a process of its own for that reason, and has
//! one test.

// Not built under `ic_approved_only`. These cover approved and non-approved
// algorithms side by side, and the feature only removes code: what they test
// of the approved algorithms is the same code in both builds, and runs in the
// default one. What the feature itself changes is tested where it changes it,
// in ic-fips, ic-ontology, ic-sig and ic-rustls.
#![cfg(not(ic_approved_only))]

use std::collections::BTreeSet;

use ironcrypto::core_types::module;
use ironcrypto::core_types::sig::SignatureAlgorithm;
use ironcrypto::core_types::traits::{
    Aead, BlockCipher, Digest, Drbg, Kdf, KeyAgreement, Mac, SignatureScheme,
};
use ironcrypto::core_types::ErrorKind;
use ironcrypto::{
    cipher, drbg, ec, hash, hpke, kdf, lms, mac, mldsa, mlkem, rsa, sig, slhdsa, xmss,
};

/// Records that `id` was shown refusing, and that it refused as it should.
struct Seen(BTreeSet<&'static str>);

impl Seen {
    fn refused<T>(
        &mut self,
        id: &'static str,
        what: &str,
        result: ironcrypto::core_types::Result<T>,
    ) {
        match result {
            Ok(_) => panic!("{id}: {what} worked in the error state"),
            Err(e) => assert_eq!(
                e.kind(),
                ErrorKind::ModuleErrorState,
                "{id}: {what} failed for another reason: {e:?}"
            ),
        }
        self.0.insert(id);
    }

    /// For the interfaces that answer with a `bool`.
    fn refused_bool(&mut self, id: &'static str, what: &str, result: bool) {
        assert!(!result, "{id}: {what} worked in the error state");
        self.0.insert(id);
    }
}

#[test]
fn every_implemented_algorithm_refuses_in_the_error_state() {
    assert!(!module::in_error_state());
    module::operational().unwrap();

    // ---- Made while the module works -------------------------------------
    let mut rng = drbg::Rng::from_entropy(&[0x5a; 48], b"error-state test").unwrap();
    let key32 = [7u8; 32];
    let message = b"made before the failure";

    let aes128 = cipher::Aes128::new(&key32[..16]).unwrap();
    let aes192 = cipher::Aes192::new(&key32[..24]).unwrap();
    let aes256 = cipher::Aes256::new(&key32).unwrap();
    let gcm128 = cipher::Aes128Gcm::new(&key32[..16]).unwrap();
    let gcm192 = cipher::Aes192Gcm::new(&key32[..24]).unwrap();
    let gcm256 = cipher::Aes256Gcm::new(&key32).unwrap();
    let chacha = cipher::ChaCha20Poly1305::new(&key32).unwrap();
    let siv128 = cipher::Aes128GcmSiv::new(&key32[..16]).unwrap();
    let siv256 = cipher::Aes256GcmSiv::new(&key32).unwrap();
    // An OPRF key, made while keys can be made.
    let oprf_key = ec::oprf::ServerKey::derive(ec::oprf::Mode::Oprf, &[2u8; 32], b"").unwrap();
    // A passphrase container, sealed while sealing is allowed.
    let mut passphrase_sealed = [0u8; 8 + kdf::passphrase::OVERHEAD];
    kdf::passphrase::seal(
        b"pw",
        &kdf::Argon2Params {
            memory_kib: kdf::passphrase::MIN_MEMORY_KIB,
            passes: 2,
            lanes: 1,
        },
        &mut rng,
        &[1u8; 8],
        &mut passphrase_sealed,
    )
    .unwrap();
    // XChaCha20-Poly1305 takes a 24-byte nonce, so it has its own message.
    let xchacha = cipher::XChaCha20Poly1305::new(&key32).unwrap();
    let xnonce = [3u8; 24];
    let mut xsealed = [0u8; 16];
    let mut xtag = [0u8; 16];
    xchacha
        .seal_detached(&xnonce, b"", &mut xsealed, &mut xtag)
        .unwrap();
    // chacha20-poly1305@openssh.com: a 64-byte key and a sequence number.
    let openssh = cipher::openssh::ChaCha20Poly1305::new(&[5u8; 64]).unwrap();
    let mut ssh_sealed = [0u8; 20];
    let mut ssh_tag = [0u8; 16];
    openssh.seal(3, &mut ssh_sealed, &mut ssh_tag).unwrap();
    // One sealed message per AEAD, so that opening is refused for a
    // ciphertext that would have opened.
    let mut sealed = [[0u8; 16]; 6];
    let mut tags = [[0u8; 16]; 6];
    let nonce = [3u8; 12];
    {
        type Seal<'a> = &'a dyn Fn(&mut [u8], &mut [u8]);
        let aeads: [Seal; 6] = [
            &|d, t| gcm128.seal_detached(&nonce, b"", d, t).unwrap(),
            &|d, t| gcm192.seal_detached(&nonce, b"", d, t).unwrap(),
            &|d, t| gcm256.seal_detached(&nonce, b"", d, t).unwrap(),
            &|d, t| chacha.seal_detached(&nonce, b"", d, t).unwrap(),
            &|d, t| siv128.seal_detached(&nonce, b"", d, t).unwrap(),
            &|d, t| siv256.seal_detached(&nonce, b"", d, t).unwrap(),
        ];
        for (i, seal) in aeads.iter().enumerate() {
            seal(&mut sealed[i], &mut tags[i]);
        }
    }
    let mut wrapped = [0u8; 40];
    cipher::Aes256Kw::wrap(&key32, &[1u8; 32], &mut wrapped).unwrap();
    // The CCM, SIV, OCB3 and XTS types, which share neither a type nor a key
    // length with the AEADs above. Two keys for XTS, whose halves must differ.
    let key64: [u8; 64] = core::array::from_fn(|i| i as u8);
    let ccm128 = cipher::Aes128Ccm::new(&key32[..16]).unwrap();
    let ccm256 = cipher::Aes256Ccm::new(&key32).unwrap();
    let siv_256 = cipher::AesSiv256::new(&key32).unwrap();
    let siv_512 = cipher::AesSiv512::new(&key64).unwrap();
    let ocb128 = cipher::Aes128Ocb3::new(&key32[..16]).unwrap();
    let ocb256 = cipher::Aes256Ocb3::new(&key32).unwrap();
    let ccm192 = cipher::Aes192Ccm::new(&key32[..24]).unwrap();
    let siv_384 = cipher::AesSiv384::new(&key64[..48]).unwrap();
    let ocb192 = cipher::Aes192Ocb3::new(&key32[..24]).unwrap();
    let xts128 = cipher::Aes128Xts::new(&key64[..32]).unwrap();
    let xts256 = cipher::Aes256Xts::new(&key64).unwrap();
    let mut modes_sealed = [[0u8; 16]; 9];
    let mut modes_tags = [[0u8; 16]; 9];
    macro_rules! seal_before {
        ($i:literal, $made:expr) => {
            $made
                .seal_detached(&nonce, b"", &mut modes_sealed[$i], &mut modes_tags[$i])
                .unwrap()
        };
    }
    seal_before!(0, ccm128);
    seal_before!(1, ccm256);
    seal_before!(2, siv_256);
    seal_before!(3, siv_512);
    seal_before!(4, ocb128);
    seal_before!(5, ocb256);
    seal_before!(6, ccm192);
    seal_before!(7, siv_384);
    seal_before!(8, ocb192);

    let mut hmac_drbg256 = drbg::HmacDrbgSha256::instantiate(&[1u8; 48], &[2u8; 16], b"").unwrap();
    let mut hmac_drbg512 = drbg::HmacDrbgSha512::instantiate(&[1u8; 48], &[2u8; 16], b"").unwrap();
    let mut ctr_drbg = drbg::CtrDrbg::instantiate(&[1u8; 48], &[2u8; 16], b"").unwrap();

    // Elliptic curves: a key pair and a signature each.
    macro_rules! ecdsa {
        ($scheme:ty) => {{
            let mut private = vec![0u8; <$scheme>::PRIVATE_KEY_LEN];
            private[<$scheme>::PRIVATE_KEY_LEN - 1] = 9;
            let mut public = vec![0u8; <$scheme>::PUBLIC_KEY_LEN];
            <$scheme>::public_key(&private, &mut public).unwrap();
            let mut signature = vec![0u8; <$scheme>::SIGNATURE_LEN];
            <$scheme>::sign(&private, message, &mut signature).unwrap();
            <$scheme>::verify(&public, message, &signature).unwrap();
            (private, public, signature)
        }};
    }
    let p256 = ecdsa!(ec::p256::EcdsaP256Sha256);
    let p384 = ecdsa!(ec::p384::EcdsaP384Sha384);
    let p521 = ecdsa!(ec::p521::EcdsaP521Sha512);
    let k1 = ecdsa!(ec::secp256k1::EcdsaSecp256k1Sha256);
    let bp256 = ecdsa!(ec::brainpool::p256r1::EcdsaBrainpoolP256r1Sha256);
    let bp384 = ecdsa!(ec::brainpool::p384r1::EcdsaBrainpoolP384r1Sha384);
    let bp512 = ecdsa!(ec::brainpool::p512r1::EcdsaBrainpoolP512r1Sha512);
    let ed = ecdsa!(ec::Ed25519);
    let ed_key = ec::Ed25519Key::from_seed(&ed.0).unwrap();
    let ed_verify = ec::Ed25519VerifyKey::from_bytes(&ed.1).unwrap();
    let ed448 = ecdsa!(ec::Ed448);
    let ed448_key = ec::Ed448Key::from_seed(&ed448.0).unwrap();
    let ed448_verify = ec::Ed448VerifyKey::from_bytes(&ed448.1).unwrap();
    // Each composite: a private key, its public key, a signature.
    let composites: Vec<_> = ironcrypto::sig::composite::Composite::ALL
        .into_iter()
        .map(|alg| {
            use ironcrypto::sig::composite;
            let mut seeded =
                ironcrypto::drbg::Rng::from_entropy(&[0x5d; 48], b"composite").unwrap();
            let mut sk = vec![0u8; alg.private_key_len()];
            let mut pk = vec![0u8; alg.public_key_len()];
            composite::generate(alg, &mut seeded, &mut sk, &mut pk).unwrap();
            let mut sig = vec![0u8; alg.signature_len()];
            let n = composite::sign(alg, &sk, message, b"", &mut seeded, &mut sig).unwrap();
            sig.truncate(n);
            (alg, sk, pk, sig)
        })
        .collect();
    // Each composite KEM: a private key, its public key, a ciphertext.
    let composite_kems: Vec<_> = hpke::composite_kem::CompositeKem::ALL
        .into_iter()
        .map(|alg| {
            use hpke::composite_kem as ck;
            let mut seeded =
                ironcrypto::drbg::Rng::from_entropy(&[0x5e; 48], b"composite kem").unwrap();
            let mut sk = vec![0u8; alg.private_key_len()];
            let mut pk = vec![0u8; alg.public_key_len()];
            ck::generate(alg, &mut seeded, &mut sk, &mut pk).unwrap();
            let mut ct = vec![0u8; alg.ciphertext_len()];
            let mut ss = [0u8; ck::SHARED_SECRET_LEN];
            ck::encapsulate(alg, &mut seeded, &pk, &mut ct, &mut ss).unwrap();
            (alg, sk, pk, ct)
        })
        .collect();

    macro_rules! ecdh {
        ($scheme:ty) => {{
            let mut private = vec![0u8; <$scheme>::PRIVATE_KEY_LEN];
            private[1] = 0x48;
            private[<$scheme>::PRIVATE_KEY_LEN - 1] = 0x49;
            let mut public = vec![0u8; <$scheme>::PUBLIC_KEY_LEN];
            <$scheme>::public_key(&private, &mut public).unwrap();
            let mut shared = vec![0u8; <$scheme>::SHARED_SECRET_LEN];
            <$scheme>::agree(&private, &public, &mut shared).unwrap();
            (private, public)
        }};
    }
    let dh256 = ecdh!(ec::p256::EcdhP256);
    let dh384 = ecdh!(ec::p384::EcdhP384);
    let dh521 = ecdh!(ec::p521::EcdhP521);
    let dhk1 = ecdh!(ec::secp256k1::EcdhSecp256k1);
    let dhbp256 = ecdh!(ec::brainpool::p256r1::EcdhBrainpoolP256r1);
    let dhbp384 = ecdh!(ec::brainpool::p384r1::EcdhBrainpoolP384r1);
    let dhbp512 = ecdh!(ec::brainpool::p512r1::EcdhBrainpoolP512r1);
    let x = ecdh!(ec::X25519);
    let x448 = ecdh!(ec::X448);
    // And each NIST curve's peer key prepared, while the module works.
    macro_rules! prepared {
        ($curve:ident, $made:expr) => {{
            let (private, public) = &$made;
            let prepared = ec::$curve::PreparedPublicKey::new(public).unwrap();
            let mut shared = vec![0u8; public.len() / 2];
            prepared.agree(private, &mut shared).unwrap();
            prepared
        }};
    }
    let prepared256 = prepared!(p256, dh256);
    let prepared384 = prepared!(p384, dh384);
    let prepared521 = prepared!(p521, dh521);
    let prepared_k1 = prepared!(secp256k1, dhk1);

    // RSA: one key, a signature under each of the six algorithms.
    let rsa_key = rsa::generate(2048, &mut rng).unwrap();
    let rsa_public = *rsa_key.public_key();
    let mut rsa_sigs = vec![[0u8; 256]; 6];
    rsa::Pkcs1Sha256::sign(&rsa_key, message, &mut rsa_sigs[0]).unwrap();
    rsa::Pkcs1Sha384::sign(&rsa_key, message, &mut rsa_sigs[1]).unwrap();
    rsa::Pkcs1Sha512::sign(&rsa_key, message, &mut rsa_sigs[2]).unwrap();
    rsa::PssSha256::sign(&rsa_key, message, &mut rng, &mut rsa_sigs[3]).unwrap();
    rsa::PssSha384::sign(&rsa_key, message, &mut rng, &mut rsa_sigs[4]).unwrap();
    rsa::PssSha512::sign(&rsa_key, message, &mut rng, &mut rsa_sigs[5]).unwrap();
    rsa::PssSha512::verify(&rsa_public, message, &rsa_sigs[5]).unwrap();

    // ML-KEM and ML-DSA: keys, a ciphertext and a signature per parameter set.
    macro_rules! ml_kem {
        ($set:ident, $scheme:ident) => {{
            use mlkem::$set as m;
            let mut ek = Box::new([0u8; m::ENCAPS_KEY_LEN]);
            let mut dk = Box::new([0u8; m::DECAPS_KEY_LEN]);
            mlkem::$scheme::keygen(&mut rng, &mut ek, &mut dk).unwrap();
            let mut ct = Box::new([0u8; m::CIPHERTEXT_LEN]);
            let mut shared = [0u8; 32];
            mlkem::$scheme::encapsulate(&mut rng, &ek, &mut ct, &mut shared).unwrap();
            // And each key prepared, while the module works.
            let prepared_ek = Box::new(m::PreparedEncapsulationKey::new(&ek).unwrap());
            let prepared_dk = Box::new(m::PreparedDecapsulationKey::new(&dk).unwrap());
            prepared_ek
                .encapsulate(&mut rng, &mut ct, &mut shared)
                .unwrap();
            prepared_dk.decapsulate(&ct, &mut shared).unwrap();
            (ek, dk, ct, prepared_ek, prepared_dk)
        }};
    }
    let kem512 = ml_kem!(kem512, MlKem512);
    let kem768 = ml_kem!(kem, MlKem768);
    let kem1024 = ml_kem!(kem1024, MlKem1024);

    macro_rules! ml_dsa {
        ($set:ident) => {{
            use mldsa::$set as m;
            let mut pk = Box::new([0u8; m::PUBLIC_KEY_LEN]);
            let mut sk = Box::new([0u8; m::SECRET_KEY_LEN]);
            assert!(m::keygen(&[4u8; 32], &mut pk, &mut sk));
            let mut signature = Box::new([0u8; m::SIGNATURE_LEN]);
            assert!(m::sign(&sk, message, b"", &[0u8; 32], &mut signature));
            assert!(m::verify(&pk, message, b"", &signature));
            let mut mu = [0u8; m::MU_LEN];
            assert!(m::mu(&pk, message, b"", &mut mu));
            assert!(m::verify_mu(&pk, &mu, &signature));
            let mut mu_signature = Box::new([0u8; m::SIGNATURE_LEN]);
            assert!(m::sign_mu(&sk, &mu, &[0u8; 32], &mut mu_signature));
            let prepared_vk = Box::new(m::PreparedVerifyingKey::new(&pk).unwrap());
            assert!(prepared_vk.verify(message, b"", &signature));
            assert!(prepared_vk.verify_mu(&mu, &signature));
            let mut ph_sig = Box::new([0u8; m::SIGNATURE_LEN]);
            assert!(m::sign_prehash(
                &sk,
                message,
                b"",
                m::PreHash::Sha256,
                &[0u8; 32],
                &mut ph_sig
            ));
            assert!(prepared_vk.verify_prehash(message, b"", m::PreHash::Sha256, &ph_sig));
            (pk, sk, signature, mu, prepared_vk, ph_sig)
        }};
    }
    let dsa44 = ml_dsa!(sign44);
    let dsa65 = ml_dsa!(sign);
    let dsa87 = ml_dsa!(sign87);

    // SLH-DSA, at the set that signs fastest.
    let slh_set = slhdsa::ParameterSet::Shake_128f;
    let (mut slh_sk, mut slh_pk) = ([0u8; 64], [0u8; 32]);
    slhdsa::keygen(slh_set, &mut rng, &mut slh_sk, &mut slh_pk).unwrap();
    let mut slh_sig = vec![0u8; slh_set.signature_len()];
    slhdsa::sign_deterministic(slh_set, &slh_sk, message, b"", &mut slh_sig).unwrap();
    slhdsa::verify(slh_set, &slh_pk, message, b"", &slh_sig).unwrap();

    // HSS/LMS: RFC 9858's case, which verifies.
    let (lms_key, lms_message, lms_signature) = lms::example();
    lms::verify(&lms_key, &lms_message, &lms_signature).unwrap();

    // XMSS: RFC 9802's certificate, which verifies.
    let (xmss_key, xmss_message, xmss_signature) = xmss::example();
    xmss::verify(&xmss_key, &xmss_message, &xmss_signature).unwrap();

    // HPKE, both KEMs: a recipient, and a context open at each end.
    let hpke_recipient = hpke::KeyPair::generate(&mut rng).unwrap();
    let (hpke_enc, mut hpke_sender) = hpke::setup_sender(
        hpke_recipient.public(),
        b"info",
        hpke::Aead::Aes256Gcm,
        &mut rng,
    )
    .unwrap();
    let hpke256_recipient = hpke::p256::KeyPair::generate(&mut rng).unwrap();
    let (hpke256_enc, mut hpke256_sender) = hpke::p256::setup_sender(
        hpke256_recipient.public(),
        b"info",
        hpke::Aead::Aes128Gcm,
        &mut rng,
    )
    .unwrap();
    let hpke256_ephemeral = hpke::p256::KeyPair::generate(&mut rng).unwrap();
    let mut hpke256_receiver = hpke::p256::setup_receiver(
        &hpke256_enc,
        &hpke256_recipient,
        b"info",
        hpke::Aead::Aes128Gcm,
    )
    .unwrap();
    let mut hpke256_sealed = [0x33u8; 16];
    let mut hpke256_tag = [0u8; 16];
    hpke256_sender
        .seal_in_place(b"", &mut hpke256_sealed, &mut hpke256_tag)
        .unwrap();
    // HPKE with the post-quantum KEMs: a recipient of each, and an
    // encapsulation and a sealed message to it, made before the error state.
    let hpke_pq: Vec<_> = [
        ("hpke-mlkem1024-p384", hpke::pq::Suite::CNSA),
        (
            "hpke-ml-kem-1024",
            hpke::pq::Suite::new(
                hpke::pq::PqKem::MlKem1024,
                hpke::Kdf::Sha384,
                hpke::Aead::Aes256Gcm,
            ),
        ),
        (
            "hpke-x-wing",
            hpke::pq::Suite::new(
                hpke::pq::PqKem::XWing,
                hpke::Kdf::Sha256,
                hpke::Aead::ChaCha20Poly1305,
            ),
        ),
        (
            "hpke-mlkem768-p256",
            hpke::pq::Suite::new(
                hpke::pq::PqKem::MlKem768P256,
                hpke::Kdf::Sha256,
                hpke::Aead::Aes128Gcm,
            ),
        ),
        (
            "hpke-ml-kem-768",
            hpke::pq::Suite::new(
                hpke::pq::PqKem::MlKem768,
                hpke::Kdf::Sha256,
                hpke::Aead::Aes128Gcm,
            ),
        ),
        (
            "hpke-ml-kem-512",
            hpke::pq::Suite::new(
                hpke::pq::PqKem::MlKem512,
                hpke::Kdf::Sha256,
                hpke::Aead::Aes128Gcm,
            ),
        ),
    ]
    .into_iter()
    .map(|(id, suite)| {
        let recipient = hpke::pq::KeyPair::generate(suite.kem, &mut rng).unwrap();
        let mut body = [0x44u8; 16];
        let mut tag = [0u8; 16];
        let enc = hpke::pq::seal_in_place(
            suite,
            recipient.public(),
            b"info",
            b"",
            &mut body,
            &mut tag,
            &mut rng,
        )
        .unwrap();
        (id, suite, recipient, enc, body, tag)
    })
    .collect();
    let hpke384_recipient = hpke::p384::KeyPair::generate(&mut rng).unwrap();
    let (hpke384_enc, mut hpke384_sender) = hpke::p384::setup_sender(
        hpke384_recipient.public(),
        b"info",
        hpke::Aead::Aes256Gcm,
        &mut rng,
    )
    .unwrap();

    let mut hpke_receiver =
        hpke::setup_receiver(&hpke_enc, &hpke_recipient, b"info", hpke::Aead::Aes256Gcm).unwrap();
    let mut hpke_sealed = [0x33u8; 16];
    let mut hpke_tag = [0u8; 16];
    hpke_sender
        .seal_in_place(b"", &mut hpke_sealed, &mut hpke_tag)
        .unwrap();
    let hpke_ephemeral = hpke::KeyPair::generate(&mut rng).unwrap();
    let hpke384_ephemeral = hpke::p384::KeyPair::generate(&mut rng).unwrap();
    let mut hpke384_receiver = hpke::p384::setup_receiver(
        &hpke384_enc,
        &hpke384_recipient,
        b"info",
        hpke::Aead::Aes256Gcm,
    )
    .unwrap();
    let mut hpke384_sealed = [0x33u8; 16];
    let mut hpke384_tag = [0u8; 16];
    hpke384_sender
        .seal_in_place(b"", &mut hpke384_sealed, &mut hpke384_tag)
        .unwrap();

    // An HMAC keyed while the module worked, for the one KDF entry point
    // that takes a MAC rather than a key.
    let keyed = mac::HmacSha256::new(&key32).unwrap();

    // Shamir: shares of a secret, three of five.
    let mut shares = [0u8; 5 * 16];
    cipher::shamir::split(&[6u8; 16], 3, 5, &mut rng, &mut shares).unwrap();

    // A software signer, made while the module works.
    let mut pkcs8 = [0u8; 64];
    let pkcs8_len = ironcrypto::pkix::PrivateKeyInfo::Ed25519(&ed.0)
        .to_der(&mut pkcs8)
        .unwrap();
    let software_signer = sig::SoftwareSigner::from_pkcs8(&pkcs8[..pkcs8_len]).unwrap();

    // A COSE_Sign1 it signed, and the key that verifies it.
    let cose_signed = sig::cose::sign1(
        message,
        &software_signer,
        sig::cose::Algorithm::EdDsa,
        &[],
        b"",
        &mut rng,
    )
    .unwrap();
    let cose_key = sig::PublicKey::from_spki(ironcrypto::core_types::sig::Signer::public_key(
        &software_signer,
    ))
    .unwrap();
    sig::cose::verify1(&cose_signed, None, b"", &cose_key).unwrap();

    // An RFC 3161 token OpenSSL issued, which verifies while the module works.
    let tst_case = ic_vectors::VectorFile::load("rfc3161-tst")
        .expect("testvectors/rfc3161-tst.json")
        .cases
        .into_iter()
        .find(|c| c["name"] == "es256")
        .unwrap();
    let tst_token = ic_vectors::hex_field(&tst_case, "token");
    let tst_data = ic_vectors::hex_field(&tst_case, "data");
    let tst_digest = ic_vectors::hex_field(&tst_case, "imprint");
    let tst_options = sig::tsp::VerifyOptions::default();
    sig::tsp::verify(&tst_token, &tst_data, &tst_options).unwrap();

    // An ic-ratchet session of each suite (CNSA 2.0 by default, and the
    // X25519 fallback), its peer's prekeys and a state key, made while the
    // module worked.
    let ratchet_key = ironcrypto::ratchet::StateKey::generate(&mut rng).unwrap();
    let ratchet_device = ironcrypto::ratchet::DeviceId::new(1).unwrap();
    let mut ratchet_party = |suite: ironcrypto::ratchet::Suite| {
        let alice = ironcrypto::ratchet::SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
        let bob = ironcrypto::ratchet::SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
        let bundle = {
            let bob = bob.identity(&mut rng).unwrap();
            let mut store = ironcrypto::ratchet::PrekeyStore::with_suite(suite, ratchet_device);
            store.generate_signed_prekey(&bob, &mut rng).unwrap();
            store
                .generate_last_resort_kem_prekey(&bob, &mut rng)
                .unwrap();
            store.bundle(bob.public(), false).unwrap()
        };
        let session = {
            let a = alice.identity(&mut rng).unwrap();
            ironcrypto::ratchet::Session::initiate(&a, ratchet_device, &bundle, &mut rng).unwrap()
        };
        let blob = session.to_blob(&ratchet_key, &mut rng).unwrap();
        (alice, session, blob)
    };
    let (ratchet_alice, mut ratchet_session, ratchet_blob) =
        ratchet_party(ironcrypto::ratchet::Suite::Cnsa2);
    let (ratchet_x_alice, mut ratchet_x_session, ratchet_x_blob) =
        ratchet_party(ironcrypto::ratchet::Suite::X25519);
    assert_eq!(ratchet_session.suite(), ironcrypto::ratchet::Suite::Cnsa2);

    // Hashers and readers made while the module worked, which must produce
    // nothing after it has failed.
    let mut sha256_before = hash::Sha256::new();
    sha256_before.update(message);
    let mut shake_before = <hash::Shake128 as Default>::default();
    ironcrypto::core_types::traits::Xof::update(&mut shake_before, message);
    let mut shake_reader_before = hash::Shake256::default().finalize_reader();
    let mut blake3_reader_before = hash::Blake3::new().finalize_xof();
    let mut hmac_before = mac::HmacSha256::new(&key32).unwrap();
    hmac_before.update(message);

    // ---- The failure ------------------------------------------------------
    module::enter_error_state();
    assert!(module::in_error_state());
    assert_eq!(
        module::operational().unwrap_err().kind(),
        ErrorKind::ModuleErrorState
    );
    assert_eq!(ironcrypto::fips::state(), ironcrypto::fips::State::Error);

    let mut seen = Seen(BTreeSet::new());
    let mut out = [0u8; 64];
    let mut block = [0u8; 16];
    let mut tag = [0u8; 16];

    // Block ciphers refuse a new key. Their per-block methods are the one
    // fallible interface left ungated, by decision: see `ic_core::module`.
    seen.refused("aes-128", "new", cipher::Aes128::new(&key32[..16]));
    seen.refused("aes-192", "new", cipher::Aes192::new(&key32[..24]));
    seen.refused("aes-256", "new", cipher::Aes256::new(&key32));

    // Modes, with keys made before the failure.
    let mut two_blocks = [0u8; 32];
    seen.refused(
        "aes-cbc",
        "encrypt",
        cipher::cbc_encrypt(&aes128, &[0u8; 16], &mut two_blocks),
    );
    seen.refused(
        "aes-cbc",
        "decrypt",
        cipher::cbc_decrypt(&aes192, &[0u8; 16], &mut two_blocks),
    );
    seen.refused(
        "aes-ctr",
        "xor",
        cipher::ctr_xor(&aes256, &[0u8; 16], &mut two_blocks),
    );
    assert_eq!(two_blocks, [0u8; 32], "a refused mode wrote nothing");
    let mut unwrapped = [0u8; 32];
    seen.refused(
        "aes-256-kw",
        "wrap",
        cipher::Aes256Kw::wrap(&key32, &[1u8; 32], &mut [0u8; 40]),
    );
    seen.refused(
        "aes-256-kw",
        "unwrap",
        cipher::Aes256Kw::unwrap(&key32, &wrapped, &mut unwrapped),
    );
    assert_eq!(unwrapped, [0u8; 32], "a refused unwrap released no key");
    seen.refused(
        "aes-128-kw",
        "wrap",
        cipher::Aes128Kw::wrap(&key32[..16], &[1u8; 16], &mut [0u8; 24]),
    );
    seen.refused(
        "aes-256-kwp",
        "wrap",
        cipher::Aes256Kwp::wrap(&key32, &[1u8; 5], &mut [0u8; 16]),
    );
    seen.refused(
        "aes-192-kwp",
        "unwrap",
        cipher::Aes192Kwp::unwrap(&key32[..24], &[0u8; 16], &mut [0u8; 16]),
    );
    seen.refused(
        "aes-192-kw",
        "wrap",
        cipher::Aes192Kw::wrap(&key32[..24], &[1u8; 16], &mut [0u8; 24]),
    );
    seen.refused(
        "aes-128-kwp",
        "wrap",
        cipher::Aes128Kwp::wrap(&key32[..16], &[1u8; 5], &mut [0u8; 16]),
    );

    // AEADs: no new key, and a key made before seals and opens nothing.
    macro_rules! aead {
        ($id:literal, $ty:ty, $made:expr, $index:literal, $key:expr) => {{
            seen.refused($id, "new", <$ty>::new($key));
            let mut data = [0u8; 16];
            seen.refused(
                $id,
                "seal",
                $made.seal_detached(&[9u8; 12], b"", &mut data, &mut tag),
            );
            assert_eq!(data, [0u8; 16], "{}: a refused seal encrypted nothing", $id);
            let mut ciphertext = sealed[$index];
            seen.refused(
                $id,
                "open",
                $made.open_detached(&nonce, b"", &mut ciphertext, &tags[$index]),
            );
            assert_eq!(
                ciphertext, sealed[$index],
                "{}: a refused open released no plaintext",
                $id
            );
        }};
    }
    aead!("aes-128-gcm", cipher::Aes128Gcm, gcm128, 0, &key32[..16]);
    aead!("aes-192-gcm", cipher::Aes192Gcm, gcm192, 1, &key32[..24]);
    aead!("aes-256-gcm", cipher::Aes256Gcm, gcm256, 2, &key32);
    aead!(
        "chacha20-poly1305",
        cipher::ChaCha20Poly1305,
        chacha,
        3,
        &key32
    );
    aead!(
        "aes-128-gcm-siv",
        cipher::Aes128GcmSiv,
        siv128,
        4,
        &key32[..16]
    );
    aead!("aes-256-gcm-siv", cipher::Aes256GcmSiv, siv256, 5, &key32);
    {
        let id = "xchacha20-poly1305";
        seen.refused(id, "new", cipher::XChaCha20Poly1305::new(&key32));
        let mut data = [0u8; 16];
        seen.refused(
            id,
            "seal",
            xchacha.seal_detached(&[9u8; 24], b"", &mut data, &mut tag),
        );
        assert_eq!(data, [0u8; 16], "{id}: a refused seal encrypted nothing");
        // Refused before a nonce is drawn: the source is never asked.
        struct Untouched;
        impl ic_core::traits::RandomSource for Untouched {
            fn fill(&mut self, _: &mut [u8]) -> ic_core::Result<()> {
                panic!("a nonce was drawn in the error state")
            }
        }
        seen.refused(
            id,
            "seal_with_random_nonce",
            xchacha.seal_with_random_nonce(&mut Untouched, b"", &mut data, &mut tag),
        );
        let mut ciphertext = xsealed;
        seen.refused(
            id,
            "open",
            xchacha.open_detached(&xnonce, b"", &mut ciphertext, &xtag),
        );
        assert_eq!(
            ciphertext, xsealed,
            "{id}: a refused open released no plaintext"
        );
    }
    {
        let id = "chacha20-poly1305-openssh";
        seen.refused(
            id,
            "new",
            cipher::openssh::ChaCha20Poly1305::new(&[5u8; 64]),
        );
        let mut data = [0u8; 20];
        seen.refused(id, "seal", openssh.seal(4, &mut data, &mut tag));
        assert_eq!(data, [0u8; 20], "{id}: a refused seal encrypted nothing");
        let length = [ssh_sealed[0], ssh_sealed[1], ssh_sealed[2], ssh_sealed[3]];
        seen.refused(id, "decrypt_length", openssh.decrypt_length(3, length));
        let mut ciphertext = ssh_sealed;
        seen.refused(id, "open", openssh.open(3, &mut ciphertext, &ssh_tag));
        assert_eq!(
            ciphertext, ssh_sealed,
            "{id}: a refused open released no plaintext"
        );
    }
    // The AEADs that take their nonce and tag lengths from the slices passed
    // in, and the ones that are not trait-compatible.
    macro_rules! newer_aead {
        ($id:literal, $ty:ty, $made:expr, $index:literal, $key:expr) => {{
            seen.refused($id, "new", <$ty>::new($key));
            let mut data = [0u8; 16];
            let mut t = [0u8; 16];
            seen.refused(
                $id,
                "seal",
                $made.seal_detached(&[9u8; 12], b"", &mut data, &mut t),
            );
            assert_eq!(data, [0u8; 16], "{}: a refused seal encrypted nothing", $id);
            let mut ciphertext = modes_sealed[$index];
            seen.refused(
                $id,
                "open",
                $made.open_detached(&nonce, b"", &mut ciphertext, &modes_tags[$index]),
            );
            assert_eq!(
                ciphertext, modes_sealed[$index],
                "{}: a refused open released no plaintext",
                $id
            );
        }};
    }
    newer_aead!("aes-128-ccm", cipher::Aes128Ccm, ccm128, 0, &key32[..16]);
    newer_aead!("aes-256-ccm", cipher::Aes256Ccm, ccm256, 1, &key32);
    newer_aead!("aes-siv-256", cipher::AesSiv256, siv_256, 2, &key32);
    newer_aead!("aes-siv-512", cipher::AesSiv512, siv_512, 3, &key64);
    newer_aead!("aes-128-ocb3", cipher::Aes128Ocb3, ocb128, 4, &key32[..16]);
    newer_aead!("aes-256-ocb3", cipher::Aes256Ocb3, ocb256, 5, &key32);
    newer_aead!("aes-192-ccm", cipher::Aes192Ccm, ccm192, 6, &key32[..24]);
    newer_aead!("aes-siv-384", cipher::AesSiv384, siv_384, 7, &key64[..48]);
    newer_aead!("aes-192-ocb3", cipher::Aes192Ocb3, ocb192, 8, &key32[..24]);
    // SIV also opens and seals over a vector of strings, not only [aad, nonce].
    {
        let mut data = [0u8; 16];
        let mut t = [0u8; 16];
        seen.refused(
            "aes-siv-256",
            "seal_ads",
            siv_256.seal_ads(&[b"a", b"b"], &mut data, &mut t),
        );
        seen.refused(
            "aes-siv-512",
            "open_ads",
            siv_512.open_ads(&[b"a"], &mut data, &t),
        );
    }
    // XTS has no tag: a key, an encryption and a decryption.
    seen.refused("aes-128-xts", "new", cipher::Aes128Xts::new(&key64[..32]));
    seen.refused("aes-256-xts", "new", cipher::Aes256Xts::new(&key64));
    for (id, result_e, result_d) in [
        (
            "aes-128-xts",
            xts128.encrypt(&[0u8; 16], &mut [1u8; 32]),
            xts128.decrypt(&[0u8; 16], &mut [1u8; 32]),
        ),
        (
            "aes-256-xts",
            xts256.encrypt(&[0u8; 16], &mut [1u8; 32]),
            xts256.decrypt(&[0u8; 16], &mut [1u8; 32]),
        ),
    ] {
        seen.refused(id, "encrypt", result_e);
        seen.refused(id, "decrypt", result_d);
    }
    // The sealer is those AEADs behind a counter.
    assert_eq!(
        cipher::Sealer::<cipher::Aes256Gcm>::new(&key32, [0u8; 4])
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::ModuleErrorState)
    );

    // MACs refuse where they are made.
    seen.refused("hmac-sha2-224", "new", mac::HmacSha224::new(b"key"));
    seen.refused("hmac-sha2-256", "new", mac::HmacSha256::new(b"key"));
    seen.refused("hmac-sha2-384", "new", mac::HmacSha384::new(b"key"));
    seen.refused("hmac-sha2-512", "new", mac::HmacSha512::new(b"key"));
    seen.refused("hmac-sha2-512-224", "new", mac::HmacSha512_224::new(b"key"));
    seen.refused("hmac-sha2-512-256", "new", mac::HmacSha512_256::new(b"key"));
    seen.refused("hmac-sha3-256", "new", mac::HmacSha3_256::new(b"key"));
    seen.refused("hmac-sha3-512", "new", mac::HmacSha3_512::new(b"key"));
    seen.refused(
        "hmac-sha2-256",
        "mac",
        mac::HmacSha256::mac(b"key", message),
    );
    seen.refused(
        "hmac-sha2-256",
        "verify",
        mac::HmacSha256::verify(b"key", message, &[0u8; 32]),
    );
    seen.refused("cmac-aes-128", "new", mac::CmacAes128::new(&key32[..16]));
    seen.refused("cmac-aes-192", "new", mac::CmacAes192::new(&key32[..24]));
    seen.refused("cmac-aes-256", "new", mac::CmacAes256::new(&key32));
    seen.refused("poly1305", "new", mac::Poly1305::new(&key32));
    // A MAC keyed before the failure produces no tag after it.
    seen.refused(
        "hmac-sha2-256",
        "finalize, keyed before",
        hmac_before.finalize(),
    );
    // KMAC is made infallibly, and refuses on output and on verification.
    let mut kmac_tag = [0u8; 32];
    seen.refused(
        "kmac128",
        "mac",
        mac::Kmac128::mac(&key32, b"", message, &mut kmac_tag),
    );
    seen.refused(
        "kmac128",
        "verify",
        mac::Kmac128::verify(&key32, b"", message, &kmac_tag),
    );
    seen.refused(
        "kmac256",
        "mac_xof",
        mac::Kmac256::mac_xof(&key32, b"", message, &mut kmac_tag),
    );
    seen.refused(
        "kmac256",
        "verify",
        mac::Kmac256::verify(&key32, b"", message, &kmac_tag),
    );
    assert_eq!(kmac_tag, [0u8; 32], "kmac: no tag");

    // Hash functions and XOFs: on output, from objects made before the
    // failure as well as after.
    seen.refused(
        "sha2-256",
        "finalize, made before",
        sha256_before.finalize(),
    );
    macro_rules! digest_refuses {
        ($($id:literal => $ty:ty),* $(,)?) => {$(
            seen.refused($id, "digest", <$ty as Digest>::digest(message));
        )*};
    }
    digest_refuses!(
        "sha2-224" => hash::Sha224,
        "sha2-256" => hash::Sha256,
        "sha2-384" => hash::Sha384,
        "sha2-512" => hash::Sha512,
        "sha2-512-224" => hash::Sha512_224,
        "sha2-512-256" => hash::Sha512_256,
        "sha3-224" => hash::Sha3_224,
        "sha3-256" => hash::Sha3_256,
        "sha3-384" => hash::Sha3_384,
        "sha3-512" => hash::Sha3_512,
    );
    let mut squeezed = [0u8; 32];
    seen.refused(
        "shake128",
        "finalize_xof, made before",
        ironcrypto::core_types::traits::Xof::finalize_xof(shake_before, &mut squeezed),
    );
    seen.refused(
        "shake128",
        "xof",
        hash::Shake128::xof(message, &mut squeezed),
    );
    seen.refused(
        "shake256",
        "xof",
        hash::Shake256::xof(message, &mut squeezed),
    );
    seen.refused(
        "shake256",
        "read, reader made before",
        shake_reader_before.read(&mut squeezed),
    );
    seen.refused(
        "cshake128",
        "xof",
        hash::CShake128::xof(b"", b"app", message, &mut squeezed),
    );
    seen.refused(
        "cshake256",
        "finalize_xof",
        hash::CShake256::new(b"", b"app").finalize_xof(&mut squeezed),
    );
    seen.refused(
        "tuplehash128",
        "hash",
        hash::TupleHash128::hash(b"", &[message], &mut squeezed),
    );
    seen.refused(
        "tuplehash256",
        "hash_xof",
        hash::TupleHash256::hash_xof(b"", &[message], &mut squeezed),
    );
    seen.refused(
        "parallelhash128",
        "hash",
        hash::ParallelHash128::hash(b"", 8, message, &mut squeezed),
    );
    seen.refused(
        "parallelhash256",
        "hash_xof",
        hash::ParallelHash256::hash_xof(b"", 8, message, &mut squeezed),
    );
    seen.refused(
        "blake2b",
        "hash",
        hash::Blake2b::hash(message, &mut squeezed),
    );
    seen.refused(
        "blake2s",
        "hash",
        hash::Blake2s::hash(message, &mut squeezed),
    );
    seen.refused("blake3", "hash", hash::Blake3::hash(message));
    seen.refused(
        "blake3",
        "fill, reader made before",
        blake3_reader_before.fill(&mut squeezed),
    );
    seen.refused(
        "blake3",
        "derive_key",
        hash::Blake3::derive_key("app 2026-10-12 test", message, &mut squeezed),
    );
    assert_eq!(squeezed, [0u8; 32], "no hash wrote output");

    // Key derivation.
    seen.refused(
        "hkdf-sha2-256",
        "derive",
        kdf::Hkdf::<mac::HmacSha256>::derive(b"secret", b"salt", b"info", &mut out),
    );
    seen.refused(
        "hkdf-sha2-256",
        "extract",
        kdf::Hkdf::<mac::HmacSha256>::extract(b"salt", b"secret", &mut out[..32]),
    );
    seen.refused(
        "hkdf-sha2-256",
        "expand",
        kdf::Hkdf::<mac::HmacSha256>::expand(&key32, b"info", &mut out),
    );
    seen.refused(
        "hkdf-sha2-384",
        "derive",
        kdf::Hkdf::<mac::HmacSha384>::derive(b"secret", b"salt", b"info", &mut out),
    );
    seen.refused(
        "hkdf-sha2-512",
        "derive",
        kdf::Hkdf::<mac::HmacSha512>::derive(b"secret", b"salt", b"info", &mut out),
    );
    seen.refused(
        "sp800-108-counter-hmac-sha2-256",
        "derive",
        kdf::kbkdf_counter::<mac::HmacSha256>(&key32, b"label", b"context", &mut out),
    );
    seen.refused(
        "x963-kdf",
        "derive",
        kdf::x963::derive(kdf::Sha2::Sha256, &key32, b"info", &mut out),
    );
    seen.refused(
        "ssh-kdf",
        "derive",
        kdf::ssh::derive(
            kdf::Sha2::Sha256,
            &[0, 0, 0, 1, 7],
            &key32,
            kdf::ssh::Letter::KeyClientToServer,
            &key32,
            &mut out,
        ),
    );
    seen.refused(
        "pbkdf2-hmac-sha2-256",
        "derive",
        kdf::pbkdf2::<mac::HmacSha256>(b"password", &[1u8; 16], 2, &mut out),
    );
    seen.refused(
        "pbkdf2-hmac-sha2-512",
        "derive",
        kdf::pbkdf2::<mac::HmacSha512>(b"password", &[1u8; 16], 2, &mut out),
    );
    seen.refused(
        "pbkdf2-hmac-sha2-224",
        "derive",
        kdf::pbkdf2::<mac::HmacSha224>(b"password", &[1u8; 16], 2, &mut out),
    );
    seen.refused(
        "pbkdf2-hmac-sha2-384",
        "derive",
        kdf::pbkdf2::<mac::HmacSha384>(b"password", &[1u8; 16], 2, &mut out),
    );
    seen.refused(
        "pbkdf2-hmac-sha2-512-224",
        "derive",
        kdf::pbkdf2::<mac::HmacSha512_224>(b"password", &[1u8; 16], 2, &mut out),
    );
    seen.refused(
        "pbkdf2-hmac-sha2-512-256",
        "derive",
        kdf::pbkdf2::<mac::HmacSha512_256>(b"password", &[1u8; 16], 2, &mut out),
    );
    let small = kdf::Argon2Params {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    {
        let id = "passphrase-seal";
        let floor = kdf::Argon2Params {
            memory_kib: kdf::passphrase::MIN_MEMORY_KIB,
            passes: 2,
            lanes: 1,
        };
        // Refused before a salt is drawn: the source is never asked.
        struct Untouched;
        impl ic_core::traits::RandomSource for Untouched {
            fn fill(&mut self, _: &mut [u8]) -> ic_core::Result<()> {
                panic!("a salt was drawn in the error state")
            }
        }
        let mut sealed_out = [0u8; 8 + kdf::passphrase::OVERHEAD];
        seen.refused(
            id,
            "seal",
            kdf::passphrase::seal(b"pw", &floor, &mut Untouched, &[1u8; 8], &mut sealed_out),
        );
        let mut back = [0xaau8; 8];
        seen.refused(
            id,
            "open",
            kdf::passphrase::open(b"pw", &passphrase_sealed, &mut back),
        );
        assert_eq!(back, [0xaau8; 8], "{id}: a refused open wrote nothing");
    }
    {
        use ironcrypto::pkix::{pbes2, PrivateKeyInfo};
        let id = "pkcs8-pbes2";
        // Refused before a salt is drawn: the source is never asked.
        struct Untouched;
        impl ic_core::traits::RandomSource for Untouched {
            fn fill(&mut self, _: &mut [u8]) -> ic_core::Result<()> {
                panic!("a salt was drawn in the error state")
            }
        }
        let key = PrivateKeyInfo::Ed25519(&[0x42u8; 32]);
        let mut out = [0u8; pbes2::encrypted_len(48)];
        seen.refused(
            id,
            "encrypt",
            key.to_encrypted_der(b"pw", pbes2::DEFAULT_ITERATIONS, &mut Untouched, &mut out),
        );
        assert_eq!(out, [0u8; pbes2::encrypted_len(48)], "{id}: plaintext left");
        // Refused before the input is even parsed.
        let mut back = [0xaau8; 64];
        seen.refused(
            id,
            "decrypt",
            pbes2::decrypt(&[0x30, 0x00], b"pw", &mut back),
        );
        assert_eq!(
            back, [0xaau8; 64],
            "{id}: a refused decrypt wrote something"
        );
    }
    {
        use hpke::opaque;
        seen.refused(
            "opaque-3dh-p256",
            "generate",
            opaque::ServerSetup::generate(&mut rng).map(|_| ()),
        );
        seen.refused(
            "opaque-3dh-p256",
            "login_start",
            opaque::login_start(b"pw", &mut rng).map(|_| ()),
        );
    }
    {
        use ec::oprf::{blind, Mode, ServerKey};
        seen.refused(
            "oprf-p256-sha256",
            "derive",
            ServerKey::derive(Mode::Oprf, &[1u8; 32], b""),
        );
        seen.refused(
            "oprf-p256-sha256",
            "evaluate",
            oprf_key.evaluate(b"input", b""),
        );
        seen.refused(
            "oprf-p256-sha256",
            "blind",
            blind(Mode::Oprf, b"input", b"", None, &mut rng).map(|_| ()),
        );
        seen.refused(
            "hash-to-curve-p256",
            "hash_to_curve",
            ec::hash_to_curve::hash_to_curve(b"m", b"dst"),
        );
    }
    seen.refused(
        "scrypt",
        "derive",
        kdf::scrypt::scrypt(
            b"password",
            b"salt",
            &kdf::scrypt::ScryptParams {
                log_n: 4,
                r: 1,
                p: 1,
            },
            &mut [0u8; 32],
        ),
    );
    seen.refused(
        "scrypt",
        "phc::verify_password",
        kdf::scrypt::phc::verify_password(
            b"password",
            "$scrypt$ln=4,r=1,p=1$AQEBAQEBAQEBAQEBAQEBAQ$AQEBAQEBAQEBAQEBAQEBAQ",
        ),
    );
    seen.refused(
        "bcrypt",
        "verify_password",
        kdf::bcrypt::verify_password(
            b"U*U",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
        ),
    );
    seen.refused(
        "yescrypt",
        "verify_password",
        kdf::yescrypt::verify_password(
            b"",
            "$y$j6.$k2XAnEHBqQ1Ct2aMXFKNa/$uRt0PX5XBXcPN8OMTEutejPUGqrWS8ZdIuU3wFAenN7",
        ),
    );
    seen.refused(
        "argon2id",
        "derive",
        kdf::argon2(
            kdf::Variant::Argon2id,
            &small,
            b"password",
            &[1u8; 16],
            &mut out[..32],
        ),
    );
    for (id, variant) in [
        ("argon2d", kdf::Variant::Argon2d),
        ("argon2i", kdf::Variant::Argon2i),
    ] {
        seen.refused(
            id,
            "derive",
            kdf::argon2(variant, &small, b"password", &[1u8; 16], &mut out[..32]),
        );
    }
    assert_eq!(out, [0u8; 64], "a refused derivation wrote nothing");

    // Random generation: no new generator, and one made before gives nothing.
    seen.refused(
        "hmac-drbg-sha2-256",
        "instantiate",
        drbg::HmacDrbgSha256::instantiate(&[1u8; 48], &[2u8; 16], b""),
    );
    seen.refused(
        "hmac-drbg-sha2-256",
        "generate",
        hmac_drbg256.generate(b"", &mut out),
    );
    seen.refused(
        "hmac-drbg-sha2-256",
        "reseed",
        hmac_drbg256.reseed(&[3u8; 48], b""),
    );
    seen.refused(
        "hmac-drbg-sha2-512",
        "generate",
        hmac_drbg512.generate(b"", &mut out),
    );
    seen.refused(
        "ctr-drbg-aes-256",
        "instantiate",
        drbg::CtrDrbg::instantiate(&[1u8; 48], &[2u8; 16], b""),
    );
    seen.refused(
        "ctr-drbg-aes-256",
        "generate",
        ctr_drbg.generate(b"", &mut out),
    );
    assert_eq!(out, [0u8; 64], "a refused generator produced nothing");
    assert_eq!(
        rng.fill(&mut out).unwrap_err().kind(),
        ErrorKind::ModuleErrorState
    );
    assert_eq!(
        drbg::Rng::from_os().err().map(|e| e.kind()),
        Some(ErrorKind::ModuleErrorState)
    );

    // Signatures: no public key, no signature, and a valid one not verified.
    macro_rules! signature {
        ($id:literal, $scheme:ty, $made:expr) => {{
            let (private, public, signature) = &$made;
            let mut buf = vec![0u8; <$scheme>::PUBLIC_KEY_LEN];
            seen.refused($id, "public_key", <$scheme>::public_key(private, &mut buf));
            let mut buf = vec![0u8; <$scheme>::SIGNATURE_LEN];
            seen.refused($id, "sign", <$scheme>::sign(private, message, &mut buf));
            assert!(buf.iter().all(|b| *b == 0), "{}: nothing was signed", $id);
            seen.refused($id, "verify", <$scheme>::verify(public, message, signature));
        }};
    }
    signature!("ecdsa-p256-sha256", ec::p256::EcdsaP256Sha256, p256);
    signature!("ecdsa-p384-sha384", ec::p384::EcdsaP384Sha384, p384);
    signature!("ecdsa-p521-sha512", ec::p521::EcdsaP521Sha512, p521);
    signature!(
        "ecdsa-secp256k1-sha256",
        ec::secp256k1::EcdsaSecp256k1Sha256,
        k1
    );
    signature!(
        "ecdsa-brainpoolp256r1-sha256",
        ec::brainpool::p256r1::EcdsaBrainpoolP256r1Sha256,
        bp256
    );
    signature!(
        "ecdsa-brainpoolp384r1-sha384",
        ec::brainpool::p384r1::EcdsaBrainpoolP384r1Sha384,
        bp384
    );
    signature!(
        "ecdsa-brainpoolp512r1-sha512",
        ec::brainpool::p512r1::EcdsaBrainpoolP512r1Sha512,
        bp512
    );
    signature!("ed25519", ec::Ed25519, ed);
    seen.refused("ed25519", "key sign", ed_key.sign(message, &mut out));
    seen.refused("ed25519", "key verify", ed_verify.verify(message, &ed.2));
    seen.refused(
        "ed25519",
        "from_seed",
        ec::Ed25519Key::from_seed(&ed.0).map(|_| ()),
    );
    signature!("ed448", ec::Ed448, ed448);
    let mut sig448 = [0u8; 114];
    seen.refused("ed448", "key sign", ed448_key.sign(message, &mut sig448));
    assert_eq!(sig448, [0u8; 114], "ed448: nothing was signed");
    seen.refused(
        "ed448",
        "key verify",
        ed448_verify.verify(message, &ed448.2),
    );
    seen.refused(
        "ed448",
        "from_seed",
        ec::Ed448Key::from_seed(&ed448.0).map(|_| ()),
    );
    for (alg, sk, pk, signature) in &composites {
        use ironcrypto::sig::composite;
        let id = alg.id();
        let mut buf = vec![0u8; alg.public_key_len()];
        seen.refused(id, "public_key", composite::public_key(*alg, sk, &mut buf));
        let mut out_sk = vec![0u8; alg.private_key_len()];
        seen.refused(
            id,
            "generate",
            composite::generate(*alg, &mut rng, &mut out_sk, &mut buf),
        );
        assert!(
            out_sk.iter().all(|b| *b == 0),
            "{id}: nothing was generated"
        );
        let mut buf = vec![0u8; alg.signature_len()];
        seen.refused(
            id,
            "sign",
            composite::sign(*alg, sk, message, b"", &mut rng, &mut buf),
        );
        assert!(buf.iter().all(|b| *b == 0), "{id}: nothing was signed");
        seen.refused(
            id,
            "verify",
            composite::verify(*alg, pk, message, b"", signature),
        );
        seen.refused(
            id,
            "verify_streamed",
            composite::verify_streamed(*alg, pk, message, b"", signature),
        );
    }
    seen.refused(
        "ecdsa-p256-sha256",
        "verify_prehash",
        ec::p256::EcdsaP256Sha256::verify_prehash(&p256.1, &[1u8; 32], &p256.2),
    );

    macro_rules! agreement {
        ($id:literal, $scheme:ty, $made:expr) => {{
            let (private, public) = &$made;
            let mut buf = vec![0u8; <$scheme>::PUBLIC_KEY_LEN];
            seen.refused($id, "public_key", <$scheme>::public_key(private, &mut buf));
            let mut shared = vec![0u8; <$scheme>::SHARED_SECRET_LEN];
            seen.refused($id, "agree", <$scheme>::agree(private, public, &mut shared));
            assert!(shared.iter().all(|b| *b == 0), "{}: no secret", $id);
        }};
    }
    agreement!("ecdh-p256", ec::p256::EcdhP256, dh256);
    agreement!("ecdh-p384", ec::p384::EcdhP384, dh384);
    agreement!("ecdh-p521", ec::p521::EcdhP521, dh521);
    agreement!("ecdh-secp256k1", ec::secp256k1::EcdhSecp256k1, dhk1);
    agreement!(
        "ecdh-brainpoolp256r1",
        ec::brainpool::p256r1::EcdhBrainpoolP256r1,
        dhbp256
    );
    agreement!(
        "ecdh-brainpoolp384r1",
        ec::brainpool::p384r1::EcdhBrainpoolP384r1,
        dhbp384
    );
    agreement!(
        "ecdh-brainpoolp512r1",
        ec::brainpool::p512r1::EcdhBrainpoolP512r1,
        dhbp512
    );
    agreement!("x25519", ec::X25519, x);
    agreement!("x448", ec::X448, x448);
    // The prepared peer keys: none can be built, and one built before the
    // failure agrees to nothing after it.
    macro_rules! prepared_refuses {
        ($id:literal, $curve:ident, $made:expr, $prepared:expr) => {{
            let (private, public) = &$made;
            seen.refused(
                $id,
                "PreparedPublicKey::new",
                ec::$curve::PreparedPublicKey::new(public),
            );
            let mut shared = vec![0u8; public.len() / 2];
            seen.refused($id, "prepared agree", $prepared.agree(private, &mut shared));
            assert!(shared.iter().all(|b| *b == 0), "{}: no secret", $id);
        }};
    }
    prepared_refuses!("ecdh-p256", p256, dh256, prepared256);
    prepared_refuses!("ecdh-p384", p384, dh384, prepared384);
    prepared_refuses!("ecdh-p521", p521, dh521, prepared521);
    prepared_refuses!("ecdh-secp256k1", secp256k1, dhk1, prepared_k1);

    let mut rsa_out = [0u8; 256];
    seen.refused(
        "rsa-pkcs1-sha256",
        "sign",
        rsa::Pkcs1Sha256::sign(&rsa_key, message, &mut rsa_out),
    );
    seen.refused(
        "rsa-pkcs1-sha256",
        "verify",
        rsa::Pkcs1Sha256::verify(&rsa_public, message, &rsa_sigs[0]),
    );
    seen.refused(
        "rsa-pkcs1-sha384",
        "verify",
        rsa::Pkcs1Sha384::verify(&rsa_public, message, &rsa_sigs[1]),
    );
    seen.refused(
        "rsa-pkcs1-sha512",
        "verify",
        rsa::Pkcs1Sha512::verify(&rsa_public, message, &rsa_sigs[2]),
    );
    seen.refused(
        "rsa-pss-sha256",
        "sign",
        rsa::PssSha256::sign(&rsa_key, message, &mut rng, &mut rsa_out),
    );
    seen.refused(
        "rsa-pss-sha256",
        "verify",
        rsa::PssSha256::verify(&rsa_public, message, &rsa_sigs[3]),
    );
    seen.refused(
        "rsa-pss-sha384",
        "verify",
        rsa::PssSha384::verify(&rsa_public, message, &rsa_sigs[4]),
    );
    seen.refused(
        "rsa-pss-sha512",
        "verify",
        rsa::PssSha512::verify(&rsa_public, message, &rsa_sigs[5]),
    );
    // RSA-OAEP and finite-field Diffie-Hellman. The module refuses before it
    // reads any input, so the ciphertext and the keys need not be genuine.
    let mut oaep_ct = vec![0u8; 256];
    let mut oaep_out = vec![0u8; 190];
    seen.refused(
        "rsa-oaep-sha256",
        "encrypt",
        rsa::OaepSha256::encrypt(&rsa_public, message, b"", &mut rng, &mut oaep_ct),
    );
    seen.refused(
        "rsa-oaep-sha256",
        "decrypt",
        rsa::OaepSha256::decrypt(&rsa_key, &rsa_sigs[3], b"", &mut oaep_out),
    );
    seen.refused(
        "rsa-oaep-sha384",
        "decrypt",
        rsa::OaepSha384::decrypt(&rsa_key, &rsa_sigs[3], b"", &mut oaep_out),
    );
    seen.refused(
        "rsa-oaep-sha512",
        "decrypt",
        rsa::OaepSha512::decrypt(&rsa_key, &rsa_sigs[3], b"", &mut oaep_out),
    );
    assert_eq!(oaep_ct, vec![0u8; 256], "rsa-oaep: no ciphertext written");
    assert_eq!(oaep_out, vec![0u8; 190], "rsa-oaep: no plaintext written");
    macro_rules! ffdh_refuses {
        ($id:literal, $scheme:ty) => {{
            let mut pk = vec![0u8; <$scheme>::PUBLIC_KEY_LEN];
            let mut shared = vec![0u8; <$scheme>::SHARED_SECRET_LEN];
            seen.refused(
                $id,
                "public_key",
                <$scheme>::public_key(&[0x91u8; 32], &mut pk),
            );
            seen.refused(
                $id,
                "agree",
                <$scheme>::agree(&[0x91u8; 32], &[2u8; 1024][..pk.len()], &mut shared),
            );
            seen.refused(
                $id,
                "validate_public_key",
                <$scheme>::validate_public_key(&[2u8; 1024][..pk.len()]),
            );
            seen.refused(
                $id,
                "generate_key_pair",
                <$scheme>::generate_key_pair(
                    &mut rng,
                    &mut [0u8; 64][..<$scheme>::PRIVATE_KEY_LEN],
                    &mut pk,
                ),
            );
            assert!(pk.iter().all(|b| *b == 0), "{}: no key", $id);
            assert!(shared.iter().all(|b| *b == 0), "{}: no secret", $id);
        }};
    }
    ffdh_refuses!("ffdhe2048", rsa::Ffdhe2048);
    ffdh_refuses!("ffdhe3072", rsa::Ffdhe3072);
    ffdh_refuses!("ffdhe4096", rsa::Ffdhe4096);
    ffdh_refuses!("ffdhe6144", rsa::Ffdhe6144);
    ffdh_refuses!("ffdhe8192", rsa::Ffdhe8192);
    ffdh_refuses!("modp-2048", rsa::Modp2048);
    ffdh_refuses!("modp-3072", rsa::Modp3072);
    ffdh_refuses!("modp-4096", rsa::Modp4096);
    ffdh_refuses!("modp-6144", rsa::Modp6144);
    ffdh_refuses!("modp-8192", rsa::Modp8192);
    assert_eq!(rsa_out, [0u8; 256], "nothing was signed");
    assert_eq!(
        rsa_public
            .raw_public(&rsa_sigs[0], &mut rsa_out)
            .unwrap_err()
            .kind(),
        ErrorKind::ModuleErrorState
    );
    assert_eq!(
        rsa_key
            .raw_private(&rsa_sigs[0], &mut rsa_out)
            .unwrap_err()
            .kind(),
        ErrorKind::ModuleErrorState
    );
    assert_eq!(
        rsa::generate(2048, &mut rng).err().map(|e| e.kind()),
        Some(ErrorKind::ModuleErrorState)
    );

    // ML-KEM.
    macro_rules! ml_kem_refuses {
        ($id:literal, $set:ident, $scheme:ident, $made:expr) => {{
            use mlkem::$set as m;
            let (ek, dk, ct, prepared_ek, prepared_dk) = &$made;
            let mut new_ek = Box::new([0u8; m::ENCAPS_KEY_LEN]);
            let mut new_dk = Box::new([0u8; m::DECAPS_KEY_LEN]);
            seen.refused(
                $id,
                "keygen",
                mlkem::$scheme::keygen(&mut rng, &mut new_ek, &mut new_dk),
            );
            let mut new_ct = Box::new([0u8; m::CIPHERTEXT_LEN]);
            let mut shared = [0u8; 32];
            seen.refused(
                $id,
                "encapsulate",
                mlkem::$scheme::encapsulate(&mut rng, ek, &mut new_ct, &mut shared),
            );
            seen.refused(
                $id,
                "decapsulate",
                mlkem::$scheme::decapsulate(dk, ct, &mut shared),
            );
            // The deterministic interfaces, which took their randomness as
            // arguments and once had nothing to return.
            seen.refused(
                $id,
                "keygen_deterministic",
                mlkem::$scheme::keygen_deterministic(
                    &[1u8; 32],
                    &[2u8; 32],
                    &mut new_ek,
                    &mut new_dk,
                ),
            );
            seen.refused(
                $id,
                "encapsulate_deterministic",
                mlkem::$scheme::encapsulate_deterministic(&[3u8; 32], ek, &mut new_ct, &mut shared),
            );
            // The prepared keys: neither can be built, and one built before
            // the failure does nothing after it.
            seen.refused(
                $id,
                "PreparedEncapsulationKey::new",
                m::PreparedEncapsulationKey::new(ek),
            );
            seen.refused(
                $id,
                "PreparedDecapsulationKey::new",
                m::PreparedDecapsulationKey::new(dk),
            );
            seen.refused(
                $id,
                "prepared encapsulate",
                prepared_ek.encapsulate(&mut rng, &mut new_ct, &mut shared),
            );
            seen.refused(
                $id,
                "prepared encapsulate_deterministic",
                prepared_ek.encapsulate_deterministic(&[3u8; 32], &mut new_ct, &mut shared),
            );
            seen.refused(
                $id,
                "prepared decapsulate",
                prepared_dk.decapsulate(ct, &mut shared),
            );
            assert_eq!(shared, [0u8; 32], "{}: no shared secret", $id);
        }};
    }
    ml_kem_refuses!("ml-kem-512", kem512, MlKem512, kem512);
    ml_kem_refuses!("ml-kem-768", kem, MlKem768, kem768);
    ml_kem_refuses!("ml-kem-1024", kem1024, MlKem1024, kem1024);

    // ML-DSA answers with a bool. Each call here returned true above.
    macro_rules! ml_dsa_refuses {
        ($id:literal, $set:ident, $made:expr) => {{
            use mldsa::$set as m;
            let (pk, sk, signature, mu, prepared_vk, ph_sig) = &$made;
            let mut new_pk = Box::new([0u8; m::PUBLIC_KEY_LEN]);
            let mut new_sk = Box::new([0u8; m::SECRET_KEY_LEN]);
            seen.refused_bool(
                $id,
                "keygen",
                m::keygen(&[4u8; 32], &mut new_pk, &mut new_sk),
            );
            let mut new_sig = Box::new([0u8; m::SIGNATURE_LEN]);
            seen.refused_bool(
                $id,
                "sign",
                m::sign(sk, message, b"", &[0u8; 32], &mut new_sig),
            );
            assert!(new_sig.iter().all(|b| *b == 0), "{}: nothing signed", $id);
            seen.refused_bool($id, "verify", m::verify(pk, message, b"", signature));
            seen.refused_bool(
                $id,
                "sign_deterministic",
                m::sign_deterministic(sk, message, b"", &mut new_sig),
            );
            let mut new_mu = [0u8; m::MU_LEN];
            seen.refused_bool($id, "mu", m::mu(pk, message, b"", &mut new_mu));
            assert!(new_mu.iter().all(|b| *b == 0), "{}: no mu computed", $id);
            seen.refused_bool($id, "sign_mu", m::sign_mu(sk, mu, &[0u8; 32], &mut new_sig));
            assert!(
                new_sig.iter().all(|b| *b == 0),
                "{}: nothing signed from mu",
                $id
            );
            seen.refused_bool($id, "verify_mu", m::verify_mu(pk, mu, signature));
            seen.refused(
                $id,
                "PreparedVerifyingKey::new",
                m::PreparedVerifyingKey::new(pk),
            );
            seen.refused(
                $id,
                "PreparedVerifyingKey::new_streamed",
                m::PreparedVerifyingKey::new_streamed(pk),
            );
            seen.refused_bool(
                $id,
                "prepared verify",
                prepared_vk.verify(message, b"", signature),
            );
            seen.refused_bool(
                $id,
                "prepared verify_prehash",
                prepared_vk.verify_prehash(message, b"", m::PreHash::Sha256, ph_sig),
            );
            seen.refused_bool(
                $id,
                "prepared verify_mu",
                prepared_vk.verify_mu(mu, signature),
            );
            seen.refused_bool(
                $id,
                "prepared mu",
                prepared_vk.mu(message, b"", &mut new_mu),
            );
            assert!(
                new_mu.iter().all(|b| *b == 0),
                "{}: prepared mu wrote nothing",
                $id
            );
        }};
    }
    ml_dsa_refuses!("ml-dsa-44", sign44, dsa44);
    ml_dsa_refuses!("ml-dsa-65", sign, dsa65);
    ml_dsa_refuses!("ml-dsa-87", sign87, dsa87);

    // SLH-DSA, both interfaces.
    let mut new_sig = vec![0u8; slh_set.signature_len()];
    seen.refused(
        "slh-dsa",
        "keygen",
        slhdsa::keygen(slh_set, &mut rng, &mut [0u8; 64], &mut [0u8; 32]),
    );
    seen.refused(
        "slh-dsa",
        "sign",
        slhdsa::sign_deterministic(slh_set, &slh_sk, message, b"", &mut new_sig),
    );
    seen.refused(
        "slh-dsa",
        "verify",
        slhdsa::verify(slh_set, &slh_pk, message, b"", &slh_sig),
    );
    seen.refused(
        "slh-dsa",
        "hash_sign",
        slhdsa::hash_sign_deterministic(
            slh_set,
            &slh_sk,
            message,
            b"",
            slhdsa::PreHash::Sha256,
            &mut new_sig,
        ),
    );
    seen.refused(
        "slh-dsa",
        "hash_verify",
        slhdsa::hash_verify(
            slh_set,
            &slh_pk,
            message,
            b"",
            slhdsa::PreHash::Sha256,
            &slh_sig,
        ),
    );
    assert!(new_sig.iter().all(|b| *b == 0), "slh-dsa: nothing signed");

    // HSS/LMS, directly and through the one call protocols use.
    seen.refused(
        "hss-lms",
        "verify",
        lms::verify(&lms_key, &lms_message, &lms_signature),
    );
    seen.refused(
        "xmss",
        "verify",
        xmss::verify(&xmss_key, &xmss_message, &xmss_signature),
    );
    assert_eq!(
        sig::verify(
            SignatureAlgorithm::HssLms,
            &sig::PublicKey::HssLms(&lms_key),
            &lms_message,
            &lms_signature
        )
        .unwrap_err()
        .kind(),
        ErrorKind::ModuleErrorState,
        "ic_sig reports the module's state, not a bad signature"
    );
    assert_eq!(
        sig::verify(
            SignatureAlgorithm::Ed25519,
            &sig::PublicKey::Ed25519(&ed.1),
            message,
            &ed.2
        )
        .unwrap_err()
        .kind(),
        ErrorKind::ModuleErrorState
    );
    // The allocation-free form checks the module's state as `verify` does.
    assert_eq!(
        sig::verify_streamed(
            SignatureAlgorithm::Ed25519,
            &sig::PublicKey::Ed25519(&ed.1),
            message,
            &ed.2
        )
        .unwrap_err()
        .kind(),
        ErrorKind::ModuleErrorState
    );

    // The software signer: a key loaded before signs nothing, and none loads.
    {
        use ironcrypto::core_types::sig::Signer;
        seen.refused(
            "ed25519",
            "software signer",
            software_signer.sign(SignatureAlgorithm::Ed25519, message, &mut rng, &mut out),
        );
        seen.refused(
            "ed25519",
            "software signer from_pkcs8",
            sig::SoftwareSigner::from_pkcs8(&pkcs8[..pkcs8_len]),
        );
    }

    // COSE_Sign1: nothing signed, and a message signed before verifies no
    // longer.
    seen.refused(
        "cose-sign1",
        "sign1",
        sig::cose::sign1(
            message,
            &software_signer,
            sig::cose::Algorithm::EdDsa,
            &[],
            b"",
            &mut rng,
        ),
    );
    seen.refused(
        "cose-sign1",
        "verify1",
        sig::cose::verify1(&cose_signed, None, b"", &cose_key),
    );

    // A time-stamp token that verified before verifies no longer, by data or
    // by imprint.
    seen.refused(
        "rfc3161-tst",
        "verify",
        sig::tsp::verify(&tst_token, &tst_data, &tst_options),
    );
    seen.refused(
        "rfc3161-tst",
        "verify_imprint",
        sig::tsp::verify_imprint(
            &tst_token,
            sig::tsp::DigestAlgorithm::Sha256,
            &tst_digest,
            &tst_options,
        ),
    );

    // HPKE: no key pair, no new context, and an open one seals nothing.
    seen.refused(
        "hpke-x25519-sha256",
        "generate",
        hpke::KeyPair::generate(&mut rng),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "setup_sender",
        hpke::setup_sender(
            hpke_recipient.public(),
            b"info",
            hpke::Aead::Aes256Gcm,
            &mut rng,
        ),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "setup_receiver",
        hpke::setup_receiver(&hpke_enc, &hpke_recipient, b"info", hpke::Aead::Aes256Gcm),
    );
    let mut data = [0u8; 16];
    seen.refused(
        "hpke-x25519-sha256",
        "seal",
        hpke_sender.seal_in_place(b"", &mut data, &mut tag),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "export",
        hpke_sender.export(b"context", &mut out),
    );
    seen.refused(
        "hpke-p256-sha256",
        "generate",
        hpke::p256::KeyPair::generate(&mut rng),
    );
    seen.refused(
        "hpke-p256-sha256",
        "setup_receiver",
        hpke::p256::setup_receiver(
            &hpke256_enc,
            &hpke256_recipient,
            b"info",
            hpke::Aead::Aes128Gcm,
        ),
    );
    seen.refused(
        "hpke-p256-sha256",
        "setup_receiver_with",
        hpke::setup_receiver_with(
            &hpke256_enc,
            &hpke256_recipient,
            b"info",
            hpke::Aead::Aes128Gcm,
        ),
    );
    seen.refused(
        "hpke-p256-sha256",
        "seal",
        hpke256_sender.seal_in_place(b"", &mut data, &mut tag),
    );
    seen.refused(
        "hpke-p384-sha384",
        "generate",
        hpke::p384::KeyPair::generate(&mut rng),
    );
    seen.refused(
        "hpke-p384-sha384",
        "setup_receiver",
        hpke::p384::setup_receiver(
            &hpke384_enc,
            &hpke384_recipient,
            b"info",
            hpke::Aead::Aes256Gcm,
        ),
    );
    seen.refused(
        "hpke-p384-sha384",
        "seal",
        hpke384_sender.seal_in_place(b"", &mut data, &mut tag),
    );
    assert_eq!(data, [0u8; 16], "hpke: nothing was sealed");
    let hpke_psk = [0x66u8; 32];
    seen.refused(
        "hpke-x25519-sha256",
        "setup_sender_psk",
        hpke::setup_sender_psk(
            hpke_recipient.public(),
            b"info",
            &hpke_psk,
            b"psk-id",
            hpke::Aead::Aes256Gcm,
            &mut rng,
        ),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "setup_sender_auth",
        hpke::setup_sender_auth(
            hpke_recipient.public(),
            b"info",
            &hpke_ephemeral,
            hpke::Aead::Aes256Gcm,
            &mut rng,
        ),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "setup_sender_auth_psk",
        hpke::setup_sender_auth_psk(
            hpke_recipient.public(),
            b"info",
            &hpke_psk,
            b"psk-id",
            &hpke_ephemeral,
            hpke::Aead::Aes256Gcm,
            &mut rng,
        ),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "setup_receiver_psk",
        hpke::setup_receiver_psk(
            &hpke_enc,
            &hpke_recipient,
            b"info",
            &hpke_psk,
            b"psk-id",
            hpke::Aead::Aes256Gcm,
        ),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "setup_receiver_auth",
        hpke::setup_receiver_auth(
            &hpke_enc,
            &hpke_recipient,
            b"info",
            hpke_ephemeral.public(),
            hpke::Aead::Aes256Gcm,
        ),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "setup_receiver_auth_psk",
        hpke::setup_receiver_auth_psk(
            &hpke_enc,
            &hpke_recipient,
            b"info",
            &hpke_psk,
            b"psk-id",
            hpke_ephemeral.public(),
            hpke::Aead::Aes256Gcm,
        ),
    );
    seen.refused(
        "hpke-p256-sha256",
        "setup_sender_auth_psk",
        hpke::p256::setup_sender_auth_psk(
            hpke256_recipient.public(),
            b"info",
            &hpke_psk,
            b"psk-id",
            &hpke256_ephemeral,
            hpke::Aead::Aes128Gcm,
            &mut rng,
        ),
    );
    seen.refused(
        "hpke-p256-sha256",
        "setup_receiver_auth_psk_with",
        hpke::setup_receiver_auth_psk_with(
            &hpke256_enc,
            &hpke256_recipient,
            b"info",
            &hpke_psk,
            b"psk-id",
            hpke256_ephemeral.public(),
            hpke::Aead::Aes128Gcm,
        ),
    );
    seen.refused(
        "hpke-p384-sha384",
        "setup_sender_auth_psk",
        hpke::p384::setup_sender_auth_psk(
            hpke384_recipient.public(),
            b"info",
            &hpke_psk,
            b"psk-id",
            &hpke384_ephemeral,
            hpke::Aead::Aes256Gcm,
            &mut rng,
        ),
    );
    seen.refused(
        "hpke-p384-sha384",
        "setup_receiver_auth_psk",
        hpke::p384::setup_receiver_auth_psk(
            &hpke384_enc,
            &hpke384_recipient,
            b"info",
            &hpke_psk,
            b"psk-id",
            hpke384_ephemeral.public(),
            hpke::Aead::Aes256Gcm,
        ),
    );
    for (id, suite, recipient, enc, body, tag) in &hpke_pq {
        seen.refused(
            id,
            "generate",
            hpke::pq::KeyPair::generate(suite.kem, &mut rng),
        );
        seen.refused(
            id,
            "from_private",
            hpke::pq::KeyPair::from_private(suite.kem, recipient.private_key()),
        );
        seen.refused(
            id,
            "setup_sender",
            hpke::pq::setup_sender(*suite, recipient.public(), b"info", &mut rng),
        );
        seen.refused(
            id,
            "setup_sender_psk",
            hpke::pq::setup_sender_psk(
                *suite,
                recipient.public(),
                b"info",
                &hpke_psk,
                b"psk-id",
                &mut rng,
            ),
        );
        seen.refused(
            id,
            "setup_receiver",
            hpke::pq::setup_receiver(*suite, enc.as_bytes(), recipient, b"info"),
        );
        seen.refused(
            id,
            "setup_receiver_psk",
            hpke::pq::setup_receiver_psk(
                *suite,
                enc.as_bytes(),
                recipient,
                b"info",
                &hpke_psk,
                b"psk-id",
            ),
        );
        // The single-shot open reports the module's state, not a failed
        // message, and leaves the ciphertext as it was.
        let mut opened = *body;
        seen.refused(
            id,
            "open_in_place",
            hpke::pq::open_in_place(
                *suite,
                recipient,
                enc.as_bytes(),
                b"info",
                b"",
                &mut opened,
                tag,
            ),
        );
        assert_eq!(&opened, body, "{id}: nothing was opened");
        seen.refused(
            id,
            "open_psk_in_place",
            hpke::pq::open_psk_in_place(
                *suite,
                recipient,
                enc.as_bytes(),
                b"info",
                &hpke_psk,
                b"psk-id",
                b"",
                &mut opened,
                tag,
            ),
        );
        assert_eq!(&opened, body, "{id}: nothing was opened (psk)");
    }

    // Shamir.
    seen.refused(
        "shamir-gf256",
        "split",
        cipher::shamir::split(&[6u8; 16], 3, 5, &mut rng, &mut [0u8; 80]),
    );
    seen.refused(
        "shamir-gf256",
        "combine",
        cipher::shamir::combine(
            &[
                (1, &shares[..16]),
                (2, &shares[16..32]),
                (3, &shares[32..48]),
            ],
            &mut block,
        ),
    );
    assert_eq!(block, [0u8; 16], "shamir: no secret was recovered");
    assert_eq!(out, [0u8; 64], "nothing above wrote to the shared buffer");

    // Every remaining function that carries the check, called by name. Most
    // of them sit outside or inside another that refuses too, so removing one
    // check alone changes nothing a caller sees; what is held here is that
    // none of them is reachable in the error state by any route.
    seen.refused(
        "aes-128",
        "new_portable",
        cipher::Aes128::new_portable(&key32[..16]),
    );
    seen.refused(
        "chacha20-poly1305",
        "chacha20_xor",
        cipher::chacha20_xor(&key32, &[0u8; 12], 0, &mut block),
    );
    seen.refused(
        "hss-lms",
        "verify_lms",
        lms::verify_lms(&lms_key[4..], &lms_message, &lms_signature[4..]),
    );
    seen.refused(
        "xmss",
        "verify_mt",
        xmss::verify_mt(&xmss_key, &xmss_message, &xmss_signature),
    );
    seen.refused(
        "hkdf-sha2-256",
        "expand_from",
        kdf::Hkdf::<mac::HmacSha256>::expand_from(&keyed, b"info", &mut out),
    );
    seen.refused(
        "argon2id",
        "argon2_full",
        kdf::argon2::argon2_full(
            kdf::Variant::Argon2id,
            &small,
            b"password",
            &[1u8; 16],
            b"",
            b"",
            &mut out[..32],
        ),
    );
    {
        use kdf::argon2::{phc, Version, ZERO_BLOCK};
        let mut memory = vec![ZERO_BLOCK; small.block_count()];
        seen.refused(
            "argon2id",
            "argon2_with_memory",
            kdf::argon2::argon2_with_memory(
                kdf::Variant::Argon2id,
                Version::V0x13,
                &small,
                b"password",
                &[1u8; 16],
                b"",
                b"",
                &mut memory,
                &mut out[..32],
            ),
        );
        seen.refused(
            "argon2id",
            "fill_memory",
            kdf::argon2::fill_memory(
                kdf::Variant::Argon2id,
                Version::V0x10,
                &small,
                b"password",
                &[1u8; 16],
                b"",
                b"",
                &mut memory,
            ),
        );
        assert!(
            memory.iter().all(|b| *b == ZERO_BLOCK),
            "a refused fill wrote nothing"
        );
        seen.refused(
            "argon2id",
            "phc::verify_password",
            phc::verify_password(
                b"password",
                "$argon2id$v=19$m=64,t=1,p=1$AQEBAQEBAQEBAQEBAQEBAQ$AQEBAQEBAQEBAQEBAQEBAQ",
            ),
        );
    }
    seen.refused(
        "ecdsa-p256-sha256",
        "public_key_compressed",
        ec::p256::EcdsaP256Sha256::public_key_compressed(&p256.0, &mut [0u8; 33]),
    );
    seen.refused(
        "ecdh-p256",
        "public_key_compressed",
        ec::p256::EcdhP256::public_key_compressed(&dh256.0, &mut [0u8; 33]),
    );
    seen.refused(
        "ctr-drbg-aes-256",
        "reseed",
        ctr_drbg.reseed(&[3u8; 48], b""),
    );
    seen.refused(
        "hmac-drbg-sha2-512",
        "instantiate",
        drbg::HmacDrbgSha512::instantiate(&[1u8; 48], &[2u8; 16], b""),
    );
    assert_eq!(
        rng.reseed_from_os().unwrap_err().kind(),
        ErrorKind::ModuleErrorState
    );
    // The same generator through the trait every key generator takes it by.
    assert_eq!(
        ironcrypto::core_types::traits::RandomSource::fill(&mut rng, &mut out)
            .unwrap_err()
            .kind(),
        ErrorKind::ModuleErrorState
    );
    assert_eq!(
        drbg::Rng::from_entropy(&[0x5a; 48], b"")
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::ModuleErrorState)
    );
    seen.refused(
        "slh-dsa",
        "keygen_internal",
        slhdsa::keygen_internal(
            slh_set,
            &[1u8; 16],
            &[2u8; 16],
            &[3u8; 16],
            &mut [0u8; 64],
            &mut [0u8; 32],
        ),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "from_private",
        hpke::KeyPair::from_private(&key32),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "derive",
        hpke::KeyPair::derive(&key32),
    );
    seen.refused(
        "hpke-x25519-sha256",
        "setup_sender_with_ephemeral",
        hpke::setup_sender_with_ephemeral(
            hpke_recipient.public(),
            b"info",
            hpke::Aead::Aes256Gcm,
            &hpke_ephemeral,
        ),
    );
    let mut ciphertext = hpke_sealed;
    seen.refused(
        "hpke-x25519-sha256",
        "open",
        hpke_receiver.open_in_place(b"", &mut ciphertext, &hpke_tag),
    );
    assert_eq!(ciphertext, hpke_sealed, "hpke: no plaintext was released");
    seen.refused(
        "hpke-p256-sha256",
        "from_private",
        hpke::p256::KeyPair::from_private(&[7u8; 32]),
    );
    seen.refused(
        "hpke-p256-sha256",
        "derive",
        hpke::p256::KeyPair::derive(&[7u8; 32]),
    );
    seen.refused(
        "hpke-p256-sha256",
        "setup_sender",
        hpke::p256::setup_sender(
            hpke256_recipient.public(),
            b"info",
            hpke::Aead::Aes128Gcm,
            &mut rng,
        ),
    );
    seen.refused(
        "hpke-p256-sha256",
        "setup_sender_with_ephemeral",
        hpke::p256::setup_sender_with_ephemeral(
            hpke256_recipient.public(),
            b"info",
            hpke::Aead::Aes128Gcm,
            &hpke256_ephemeral,
        ),
    );
    let mut ciphertext = hpke256_sealed;
    seen.refused(
        "hpke-p256-sha256",
        "open",
        hpke256_receiver.open_in_place(b"", &mut ciphertext, &hpke256_tag),
    );
    assert_eq!(
        ciphertext, hpke256_sealed,
        "hpke: no plaintext was released"
    );
    seen.refused(
        "hpke-p384-sha384",
        "from_private",
        hpke::p384::KeyPair::from_private(&[7u8; 48]),
    );
    seen.refused(
        "hpke-p384-sha384",
        "derive",
        hpke::p384::KeyPair::derive(&[7u8; 48]),
    );
    seen.refused(
        "hpke-p384-sha384",
        "setup_sender",
        hpke::p384::setup_sender(
            hpke384_recipient.public(),
            b"info",
            hpke::Aead::Aes256Gcm,
            &mut rng,
        ),
    );
    seen.refused(
        "hpke-p384-sha384",
        "setup_sender_with_ephemeral",
        hpke::p384::setup_sender_with_ephemeral(
            hpke384_recipient.public(),
            b"info",
            hpke::Aead::Aes256Gcm,
            &hpke384_ephemeral,
        ),
    );
    let mut ciphertext = hpke384_sealed;
    seen.refused(
        "hpke-p384-sha384",
        "open",
        hpke384_receiver.open_in_place(b"", &mut ciphertext, &hpke384_tag),
    );
    assert_eq!(
        ciphertext, hpke384_sealed,
        "hpke: no plaintext was released"
    );

    // X-Wing: no key from a seed, no encapsulation, no decapsulation, and
    // no shared secret written by any of them.
    let mut xw_sk = [0u8; hpke::xwing::DECAPS_KEY_LEN];
    let mut xw_pk = [0u8; hpke::xwing::ENCAPS_KEY_LEN];
    let mut xw_ct = [0u8; hpke::xwing::CIPHERTEXT_LEN];
    let mut xw_ss = [0u8; hpke::xwing::SHARED_SECRET_LEN];
    seen.refused(
        "x-wing",
        "generate_key_pair",
        hpke::xwing::generate_key_pair(&mut rng, &mut xw_sk, &mut xw_pk),
    );
    seen.refused(
        "x-wing",
        "generate_key_pair_derand",
        hpke::xwing::generate_key_pair_derand(&[7u8; 32], &mut xw_pk),
    );
    seen.refused(
        "x-wing",
        "encapsulate_derand",
        hpke::xwing::encapsulate_derand(&xw_pk, &[9u8; 64], &mut xw_ct, &mut xw_ss),
    );
    seen.refused(
        "x-wing",
        "decapsulate",
        hpke::xwing::decapsulate(&[7u8; 32], &xw_ct, &mut xw_ss),
    );
    assert_eq!(
        xw_pk,
        [0u8; hpke::xwing::ENCAPS_KEY_LEN],
        "x-wing: no key written"
    );
    assert_eq!(xw_ss, [0u8; 32], "x-wing: no shared secret written");

    // FrodoKEM-1344, both variants: no key pair, from the DRBG or from given
    // seeds, no encapsulation, no decapsulation, and nothing written by any
    // of them.
    {
        use ironcrypto::frodokem::{
            FrodoKem1344Aes, FrodoKem1344Shake, CIPHERTEXT_LEN, PUBLIC_KEY_LEN, SECRET_KEY_LEN,
        };
        let mut pk = vec![0u8; PUBLIC_KEY_LEN];
        let mut sk = vec![0u8; SECRET_KEY_LEN];
        let mut ct = vec![0u8; CIPHERTEXT_LEN];
        let mut ss = [0u8; 32];
        macro_rules! frodo_refuses {
            ($id:literal, $t:ty) => {
                seen.refused(
                    $id,
                    "keygen",
                    <$t>::keygen_slices(&mut rng, &mut pk, &mut sk),
                );
                seen.refused(
                    $id,
                    "keygen_deterministic",
                    <$t>::keygen_deterministic(
                        &[7u8; 112],
                        (&mut pk[..]).try_into().unwrap(),
                        (&mut sk[..]).try_into().unwrap(),
                    ),
                );
                seen.refused(
                    $id,
                    "encapsulate",
                    <$t>::encapsulate_slices(&mut rng, &pk, &mut ct, &mut ss),
                );
                seen.refused(
                    $id,
                    "encapsulate_deterministic",
                    <$t>::encapsulate_deterministic(
                        &[9u8; 96],
                        (&pk[..]).try_into().unwrap(),
                        (&mut ct[..]).try_into().unwrap(),
                        &mut ss,
                    ),
                );
                seen.refused(
                    $id,
                    "decapsulate",
                    <$t>::decapsulate_slices(&sk, &ct, &mut ss),
                );
            };
        }
        frodo_refuses!("frodokem-1344-shake", FrodoKem1344Shake);
        frodo_refuses!("frodokem-1344-aes", FrodoKem1344Aes);
        assert!(
            pk.iter().all(|&b| b == 0),
            "frodokem: no public key written"
        );
        assert!(
            sk.iter().all(|&b| b == 0),
            "frodokem: no secret key written"
        );
        assert!(
            ct.iter().all(|&b| b == 0),
            "frodokem: no ciphertext written"
        );
        assert_eq!(ss, [0u8; 32], "frodokem: no shared secret written");
    }

    // The other FrodoKEM and eFrodoKEM sets, each with buffers of its own
    // sizes: the same refusals, and nothing written.
    {
        macro_rules! frodo_set_refuses {
            ($id:literal, $t:ident) => {{
                use ironcrypto::frodokem::$t as T;
                let mut pk = vec![0u8; T::PUBLIC_KEY_LEN];
                let mut sk = vec![0u8; T::SECRET_KEY_LEN];
                let mut ct = vec![0u8; T::CIPHERTEXT_LEN];
                let mut ss = vec![0u8; T::SHARED_SECRET_LEN];
                seen.refused($id, "keygen", T::keygen_slices(&mut rng, &mut pk, &mut sk));
                seen.refused(
                    $id,
                    "keygen_deterministic",
                    T::keygen_deterministic(
                        &[7u8; T::KEYGEN_RANDOMNESS_LEN],
                        (&mut pk[..]).try_into().unwrap(),
                        (&mut sk[..]).try_into().unwrap(),
                    ),
                );
                seen.refused(
                    $id,
                    "encapsulate",
                    T::encapsulate_slices(&mut rng, &pk, &mut ct, &mut ss),
                );
                seen.refused(
                    $id,
                    "encapsulate_deterministic",
                    T::encapsulate_deterministic(
                        &[9u8; T::ENCAPS_RANDOMNESS_LEN],
                        (&pk[..]).try_into().unwrap(),
                        (&mut ct[..]).try_into().unwrap(),
                        (&mut ss[..]).try_into().unwrap(),
                    ),
                );
                seen.refused($id, "decapsulate", T::decapsulate_slices(&sk, &ct, &mut ss));
                for (what, buf) in [
                    ("public key", &pk),
                    ("secret key", &sk),
                    ("ciphertext", &ct),
                    ("shared secret", &ss),
                ] {
                    assert!(buf.iter().all(|&b| b == 0), "{}: no {what} written", $id);
                }
            }};
        }
        frodo_set_refuses!("frodokem-640-shake", FrodoKem640Shake);
        frodo_set_refuses!("frodokem-640-aes", FrodoKem640Aes);
        frodo_set_refuses!("frodokem-976-shake", FrodoKem976Shake);
        frodo_set_refuses!("frodokem-976-aes", FrodoKem976Aes);
        frodo_set_refuses!("efrodokem-640-shake", EFrodoKem640Shake);
        frodo_set_refuses!("efrodokem-640-aes", EFrodoKem640Aes);
        frodo_set_refuses!("efrodokem-976-shake", EFrodoKem976Shake);
        frodo_set_refuses!("efrodokem-976-aes", EFrodoKem976Aes);
        frodo_set_refuses!("efrodokem-1344-shake", EFrodoKem1344Shake);
        frodo_set_refuses!("efrodokem-1344-aes", EFrodoKem1344Aes);
    }

    // MLKEM1024-P384: no key from a seed, no encapsulation, no decapsulation,
    // and no shared secret written by any of them.
    use hpke::mlkem1024_p384 as hk;
    let mut hk_sk = [0u8; hk::DECAPS_KEY_LEN];
    let mut hk_ek = [0u8; hk::ENCAPS_KEY_LEN];
    let mut hk_ct = [0u8; hk::CIPHERTEXT_LEN];
    let mut hk_ss = [0u8; hk::SHARED_SECRET_LEN];
    seen.refused(
        "mlkem1024-p384",
        "generate_key_pair",
        hk::generate_key_pair(&mut rng, &mut hk_sk, &mut hk_ek),
    );
    seen.refused(
        "mlkem1024-p384",
        "generate_key_pair_derand",
        hk::generate_key_pair_derand(&[7u8; 32], &mut hk_ek),
    );
    seen.refused(
        "mlkem1024-p384",
        "encapsulate_derand",
        hk::encapsulate_derand(&hk_ek, &[9u8; 80], &mut hk_ct, &mut hk_ss),
    );
    seen.refused(
        "mlkem1024-p384",
        "decapsulate",
        hk::decapsulate(&[7u8; 32], &hk_ct, &mut hk_ss),
    );
    assert_eq!(
        hk_ek,
        [0u8; hk::ENCAPS_KEY_LEN],
        "mlkem1024-p384: no key written"
    );
    assert_eq!(hk_ss, [0u8; 32], "mlkem1024-p384: no shared secret written");

    // MLKEM768-P256: no key from a seed, no encapsulation, no decapsulation,
    // and no shared secret written by any of them.
    {
        use hpke::mlkem768_p256 as hk256;
        let mut hk_sk = [0u8; hk256::DECAPS_KEY_LEN];
        let mut hk_ek = [0u8; hk256::ENCAPS_KEY_LEN];
        let mut hk_ct = [0u8; hk256::CIPHERTEXT_LEN];
        let mut hk_ss = [0u8; hk256::SHARED_SECRET_LEN];
        seen.refused(
            "mlkem768-p256",
            "generate_key_pair",
            hk256::generate_key_pair(&mut rng, &mut hk_sk, &mut hk_ek),
        );
        seen.refused(
            "mlkem768-p256",
            "generate_key_pair_derand",
            hk256::generate_key_pair_derand(&[7u8; 32], &mut hk_ek),
        );
        seen.refused(
            "mlkem768-p256",
            "encapsulate_derand",
            hk256::encapsulate_derand(
                &hk_ek,
                &[9u8; hk256::ENCAPS_RANDOMNESS_LEN],
                &mut hk_ct,
                &mut hk_ss,
            ),
        );
        seen.refused(
            "mlkem768-p256",
            "decapsulate",
            hk256::decapsulate(&[7u8; 32], &hk_ct, &mut hk_ss),
        );
        assert_eq!(
            hk_ek,
            [0u8; hk256::ENCAPS_KEY_LEN],
            "mlkem768-p256: no key written"
        );
        assert_eq!(hk_ss, [0u8; 32], "mlkem768-p256: no shared secret written");
    }

    // ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384: no key generated or
    // derived, no encapsulation, no decapsulation, and nothing written. The
    // combiner on its own takes no secret key and is not a service.
    {
        use hpke::mlkem1024_frodokem1344_p384 as kem;
        let id = "mlkem1024-frodokem1344-ecdh-p384";
        let mut dk = vec![0u8; kem::DECAPS_KEY_LEN];
        let mut ek = vec![0u8; kem::ENCAPS_KEY_LEN];
        let mut ct = vec![0u8; kem::CIPHERTEXT_LEN];
        let mut ss = [0u8; kem::SHARED_SECRET_LEN];
        seen.refused(
            id,
            "generate_key_pair_slices",
            kem::generate_key_pair_slices(&mut rng, &mut dk, &mut ek),
        );
        seen.refused(
            id,
            "generate_key_pair_derand",
            kem::generate_key_pair_derand(
                &[7u8; kem::KEYGEN_RANDOMNESS_LEN],
                (&mut dk[..]).try_into().unwrap(),
                (&mut ek[..]).try_into().unwrap(),
            ),
        );
        seen.refused(
            id,
            "encapsulate_slices",
            kem::encapsulate_slices(&mut rng, &ek, &mut ct, &mut ss),
        );
        seen.refused(
            id,
            "encapsulate_derand",
            kem::encapsulate_derand(
                (&ek[..]).try_into().unwrap(),
                &[9u8; kem::ENCAPS_RANDOMNESS_LEN],
                (&mut ct[..]).try_into().unwrap(),
                &mut ss,
            ),
        );
        seen.refused(
            id,
            "decapsulate_slices",
            kem::decapsulate_slices(&dk, &ct, &mut ss),
        );
        assert!(
            dk.iter().all(|&b| b == 0),
            "{id}: no decapsulation key written"
        );
        assert!(
            ek.iter().all(|&b| b == 0),
            "{id}: no encapsulation key written"
        );
        assert!(ct.iter().all(|&b| b == 0), "{id}: no ciphertext written");
        assert_eq!(ss, [0u8; 32], "{id}: no shared secret written");
    }

    // Composite ML-KEM: no key generated or derived, no validation, no
    // encapsulation either way, no decapsulation, and nothing written.
    for (alg, sk, pk, ct) in &composite_kems {
        use hpke::composite_kem as ck;
        let id = alg.id();
        let mut out_sk = vec![0u8; alg.private_key_len()];
        let mut out_pk = vec![0u8; alg.public_key_len()];
        let mut out_ct = vec![0u8; alg.ciphertext_len()];
        let mut ss = [0u8; ck::SHARED_SECRET_LEN];
        seen.refused(
            id,
            "generate",
            ck::generate(*alg, &mut rng, &mut out_sk, &mut out_pk),
        );
        seen.refused(id, "public_key", ck::public_key(*alg, sk, &mut out_pk));
        seen.refused(id, "validate_public_key", ck::validate_public_key(*alg, pk));
        seen.refused(
            id,
            "private_key_from_parts",
            ck::private_key_from_parts(
                *alg,
                &[1u8; 64],
                &sk[71..71 + alg.scalar_len()],
                &mut out_sk,
            ),
        );
        seen.refused(
            id,
            "encapsulate",
            ck::encapsulate(*alg, &mut rng, pk, &mut out_ct, &mut ss),
        );
        let scalar = &sk[71..71 + alg.scalar_len()];
        seen.refused(
            id,
            "encapsulate_derand",
            ck::encapsulate_derand(*alg, pk, &[9u8; 32], scalar, &mut out_ct, &mut ss),
        );
        seen.refused(id, "decapsulate", ck::decapsulate(*alg, sk, ct, &mut ss));
        seen.refused(id, "self_test", ck::self_test(*alg));
        assert!(
            out_sk.iter().all(|b| *b == 0)
                && out_pk.iter().all(|b| *b == 0)
                && out_ct.iter().all(|b| *b == 0),
            "{id}: nothing written"
        );
        assert_eq!(ss, [0u8; 32], "{id}: no shared secret written");
    }
    assert_eq!(out, [0u8; 64], "nothing above wrote to the shared buffer");
    assert_eq!(block, [0u8; 16]);

    {
        use ironcrypto::ratchet::{provision, Session, SoftwareIdentity, Suite};
        let id = "ic-ratchet-cnsa2";
        seen.refused(
            id,
            "encrypt",
            ratchet_session.encrypt(b"x", &mut rng).map(|_| ()),
        );
        seen.refused(
            id,
            "from_blob",
            Session::from_blob(&ratchet_key, &ratchet_blob).map(|_| ()),
        );
        seen.refused(id, "identity", ratchet_alice.identity(&mut rng).map(|_| ()));
        seen.refused(
            id,
            "generate",
            SoftwareIdentity::generate(&mut rng).map(|_| ()),
        );
        seen.refused(
            id,
            "provision::offer",
            provision::offer(&mut rng).map(|_| ()),
        );
        let id = "ic-ratchet-pqxdh-triple";
        seen.refused(
            id,
            "encrypt",
            ratchet_x_session.encrypt(b"x", &mut rng).map(|_| ()),
        );
        seen.refused(
            id,
            "from_blob",
            Session::from_blob(&ratchet_key, &ratchet_x_blob).map(|_| ()),
        );
        seen.refused(
            id,
            "identity",
            ratchet_x_alice.identity(&mut rng).map(|_| ()),
        );
        seen.refused(
            id,
            "generate",
            SoftwareIdentity::generate_suite(Suite::X25519, &mut rng).map(|_| ()),
        );
    }

    // ---- The list is the ontology's ---------------------------------------
    let mut missing = Vec::new();
    for entry in ironcrypto::ontology::all() {
        if entry.status != ironcrypto::ontology::ImplStatus::Available {
            continue;
        }
        if seen.0.contains(entry.id) {
            continue;
        }
        missing.push(entry.id);
    }
    assert!(
        missing.is_empty(),
        "implemented, and not shown refusing in the error state: {missing:?}"
    );
    // Every name recorded above is a real entry, so a typo cannot stand in
    // for coverage.
    for id in &seen.0 {
        assert!(
            ironcrypto::ontology::get(id).is_some(),
            "{id} is not an entry"
        );
    }
    println!("{} algorithms refuse", seen.0.len());
}
