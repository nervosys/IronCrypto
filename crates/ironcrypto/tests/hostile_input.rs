//! Every public entry point that parses bytes an attacker chooses.
//!
//! ML-DSA got this treatment when its verifier was written, and ML-KEM's
//! decapsulation has its own. This is the same discipline applied across the
//! whole facade, in one place, so that adding an algorithm without hardening it
//! is visible rather than merely possible.
//!
//! What makes that true is `the_suite_hammers_every_implemented_primitive`,
//! which asks the ontology what this build implements and requires every
//! answer to be hammered here or to name where it is hammered instead.
//! Until it existed the targets were a hand-written list, and six had
//! quietly drifted out of it.
//!
//! Three properties per target, and the third is what stops the first two being
//! decoration:
//!
//! - **Total.** The call returns for every input. No panic, no out-of-range
//!   index, no arithmetic overflow. This library is `no_std`-capable, and in a
//!   `no_std` deployment a panic is not an exception someone catches — it is
//!   the end of the program. "Returns an error" and "aborts" are very different
//!   answers to a malformed signature.
//! - **Sound.** Nothing forged is accepted. Random bytes, mutations of a valid
//!   input, and the degenerate all-zero and all-ones cases are all rejected.
//! - **Deep.** Enough hostile input survives the cheap length checks to reach
//!   the actual cryptography. A suite where every candidate is rejected on
//!   length would satisfy the two properties above while testing nothing, which
//!   is how the PKIX fuzzer managed to prove nothing on its first attempt.
//!
//! # What this does not do
//!
//! It does not establish correctness — that is what the known-answer tests and
//! the independent oracles beside each implementation are for. It establishes
//! that the parsing surface cannot be made to misbehave, which is a different
//! question and one that can be settled here.
//!
//! Timing is also out of scope. Constant-time construction is argued where it
//! matters in each module; measuring it reliably needs a quieter machine than a
//! test suite runs on, and a flaky timing test is worse than none.

// Not built under `ic_approved_only`. These cover approved and non-approved
// algorithms side by side, and the feature only removes code: what they test
// of the approved algorithms is the same code in both builds, and runs in the
// default one. What the feature itself changes is tested where it changes it,
// in ic-fips, ic-ontology, ic-sig and ic-rustls.
#![cfg(not(ic_approved_only))]

use ironcrypto::core_types::traits::{Aead, KeyAgreement, SignatureScheme};
use ironcrypto::{cipher, drbg, ec, hpke, kdf, mlkem, pkix, rsa};

/// SplitMix64, so every failure reproduces exactly.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn byte(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % (n as u64)) as usize
    }

    fn fill(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = self.byte();
        }
    }
}

/// The shapes worth trying against any byte-consuming entry point.
///
/// Random bytes alone miss the degenerate cases, and those are exactly where an
/// unchecked length or an empty-slice index tends to live.
fn hostile_inputs(rng: &mut Rng, len: usize, count: usize) -> Vec<Vec<u8>> {
    let mut out = vec![
        vec![0u8; len],
        vec![0xffu8; len],
        vec![0x80u8; len],
        Vec::new(),
        vec![0u8; len.saturating_sub(1)],
        vec![0u8; len + 1],
    ];
    for _ in 0..count {
        let mut v = vec![0u8; len];
        rng.fill(&mut v);
        out.push(v);
    }
    out
}

// ---------------------------------------------------------------------------
// Signature verification
// ---------------------------------------------------------------------------

/// Run a signature scheme's verifier against hostile keys and signatures.
///
/// Returns how many candidates were well-formed enough to reach the
/// cryptography, which the callers assert on: a verifier that rejected
/// everything on length would otherwise look perfectly hardened.
fn hammer_signature<S: SignatureScheme>(
    rng: &mut Rng,
    good_pk: &[u8],
    good_sig: &[u8],
    message: &[u8],
) -> usize {
    let mut deep = 0;

    // Hostile signatures under the genuine key.
    for sig in hostile_inputs(rng, good_sig.len(), 40) {
        if sig.len() == good_sig.len() {
            deep += 1;
        }
        assert!(
            S::verify(good_pk, message, &sig).is_err(),
            "{}: a forged signature was accepted",
            S::NAME
        );
    }

    // Hostile keys under the genuine signature.
    for pk in hostile_inputs(rng, good_pk.len(), 40) {
        let _ = S::verify(&pk, message, good_sig);
    }

    // Mutations of the genuine signature, which get past every length check.
    for _ in 0..60 {
        let mut bad = good_sig.to_vec();
        let at = rng.below(bad.len());
        bad[at] ^= 1 << rng.below(8);
        if bad == good_sig {
            continue;
        }
        deep += 1;
        assert!(
            S::verify(good_pk, message, &bad).is_err(),
            "{}: a mutated signature was accepted",
            S::NAME
        );
    }

    // And the genuine one still works, so the loop above was not passing
    // because verification rejects everything.
    assert!(
        S::verify(good_pk, message, good_sig).is_ok(),
        "{}: the genuine signature stopped verifying",
        S::NAME
    );
    deep
}

#[test]
fn ecdsa_verification_is_total_and_sound() {
    let mut rng = Rng::new(0x1111);
    let message = b"a message that was genuinely signed";

    // P-256
    let sk = [7u8; 32];
    let mut pk = [0u8; 65];
    ec::p256::EcdsaP256Sha256::public_key(&sk, &mut pk).unwrap();
    let mut sig = [0u8; 64];
    ec::p256::EcdsaP256Sha256::sign(&sk, message, &mut sig).unwrap();
    let deep = hammer_signature::<ec::p256::EcdsaP256Sha256>(&mut rng, &pk, &sig, message);
    assert!(deep > 80, "too few candidates reached P-256: {deep}");

    // P-384
    let sk = [9u8; 48];
    let mut pk = [0u8; 97];
    ec::p384::EcdsaP384Sha384::public_key(&sk, &mut pk).unwrap();
    let mut sig = [0u8; 96];
    ec::p384::EcdsaP384Sha384::sign(&sk, message, &mut sig).unwrap();
    let deep = hammer_signature::<ec::p384::EcdsaP384Sha384>(&mut rng, &pk, &sig, message);
    assert!(deep > 80, "too few candidates reached P-384: {deep}");

    // P-521. Its field arithmetic is the awkward one -- 521 bits is no multiple
    // of a limb, so the top limb is partly used and every reduction has to know
    // it -- and it had no hostile coverage at either level until now.
    // The top byte must stay clear: n is just under 2^521, so a 66-byte scalar
    // of 0x0b bytes exceeds it and key generation refuses -- correctly.
    let mut sk = [11u8; 66];
    sk[0] = 0;
    let mut pk = [0u8; 133];
    ec::p521::EcdsaP521Sha512::public_key(&sk, &mut pk).unwrap();
    let mut sig = [0u8; 132];
    ec::p521::EcdsaP521Sha512::sign(&sk, message, &mut sig).unwrap();
    let deep = hammer_signature::<ec::p521::EcdsaP521Sha512>(&mut rng, &pk, &sig, message);
    assert!(deep > 80, "too few candidates reached P-521: {deep}");

    // secp256k1 and the Brainpool r1 curves: the same hostile keys and
    // signatures, through each curve's own verifier. A `deep` count is the
    // proof the candidates got past the length checks into the arithmetic.
    macro_rules! other_curve {
        ($scheme:ty, $sk:expr, $pk:literal, $sig:literal) => {{
            let sk = $sk;
            let mut pk = [0u8; $pk];
            <$scheme>::public_key(&sk, &mut pk).unwrap();
            let mut sig = [0u8; $sig];
            <$scheme>::sign(&sk, message, &mut sig).unwrap();
            let deep = hammer_signature::<$scheme>(&mut rng, &pk, &sig, message);
            assert!(
                deep > 80,
                "too few candidates reached {}: {deep}",
                stringify!($scheme)
            );
        }};
    }
    other_curve!(ec::secp256k1::EcdsaSecp256k1Sha256, [13u8; 32], 65, 64);
    other_curve!(
        ec::brainpool::p256r1::EcdsaBrainpoolP256r1Sha256,
        [14u8; 32],
        65,
        64
    );
    other_curve!(
        ec::brainpool::p384r1::EcdsaBrainpoolP384r1Sha384,
        [15u8; 48],
        97,
        96
    );
    other_curve!(
        ec::brainpool::p512r1::EcdsaBrainpoolP512r1Sha512,
        [16u8; 64],
        129,
        128
    );
}

#[test]
fn ed25519_verification_is_total_and_sound() {
    let mut rng = Rng::new(0x2222);
    let message = b"a message that was genuinely signed";
    let sk = [3u8; 32];
    let mut pk = [0u8; 32];
    ec::Ed25519::public_key(&sk, &mut pk).unwrap();
    let mut sig = [0u8; 64];
    ec::Ed25519::sign(&sk, message, &mut sig).unwrap();
    let deep = hammer_signature::<ec::Ed25519>(&mut rng, &pk, &sig, message);
    assert!(deep > 80, "too few candidates reached Ed25519: {deep}");
}

/// The composites have no `SignatureScheme` impl -- they take a context --
/// so this is `hammer_signature`'s three passes written out for them.
#[cfg(not(ic_approved_only))]
#[test]
fn composite_verification_is_total_and_sound() {
    use ironcrypto::sig::composite::{self, Composite};
    // `verify`, with `verify_streamed` held to the same result on every
    // hostile input.
    let verify = |alg: Composite, pk: &[u8], message: &[u8], sig: &[u8]| {
        let result = composite::verify(alg, pk, message, b"", sig);
        assert_eq!(
            composite::verify_streamed(alg, pk, message, b"", sig),
            result,
            "{}",
            alg.id()
        );
        result
    };
    let mut rng = Rng::new(0x5151);
    let message = b"a message that was genuinely signed";
    for alg in Composite::ALL {
        let mut seeded = drbg::Rng::from_entropy(&[0x51; 48], b"hostile composite").unwrap();
        let mut sk = vec![0u8; alg.private_key_len()];
        let mut pk = vec![0u8; alg.public_key_len()];
        composite::generate(alg, &mut seeded, &mut sk, &mut pk).unwrap();
        let mut sig = vec![0u8; alg.signature_len()];
        let n = composite::sign(alg, &sk, message, b"", &mut seeded, &mut sig).unwrap();
        sig.truncate(n);
        let mut deep = 0;
        for bad in hostile_inputs(&mut rng, sig.len(), 20) {
            if bad.len() == sig.len() {
                deep += 1;
            }
            assert!(verify(alg, &pk, message, &bad).is_err(), "{}", alg.id());
        }
        for bad_pk in hostile_inputs(&mut rng, pk.len(), 20) {
            let _ = verify(alg, &bad_pk, message, &sig);
        }
        for _ in 0..30 {
            let mut bad = sig.clone();
            let at = rng.below(bad.len());
            bad[at] ^= 1 << rng.below(8);
            deep += 1;
            assert!(verify(alg, &pk, message, &bad).is_err(), "{}", alg.id());
        }
        assert!(deep > 40, "too few candidates reached {}: {deep}", alg.id());
    }
}

#[test]
fn ed448_verification_is_total_and_sound() {
    let mut rng = Rng::new(0x4848);
    let message = b"a message that was genuinely signed";
    let sk = [3u8; 57];
    let mut pk = [0u8; 57];
    ec::Ed448::public_key(&sk, &mut pk).unwrap();
    let mut sig = [0u8; 114];
    ec::Ed448::sign(&sk, message, &mut sig).unwrap();
    let deep = hammer_signature::<ec::Ed448>(&mut rng, &pk, &sig, message);
    assert!(deep > 80, "too few candidates reached Ed448: {deep}");
}

#[test]
fn rsa_verification_is_total_and_sound() {
    let mut rng = Rng::new(0x3333);
    let message = b"a message that was genuinely signed";
    // `ic-rsa`'s pinned test key is test-only inside that crate, so this
    // generates one. It costs a few seconds, which is why the two schemes
    // share it rather than each making their own.
    let mut gen = drbg::Rng::from_entropy(&[0x5cu8; 32], b"hostile-input/rsa").unwrap();
    let key = rsa::generate(2048, &mut gen).expect("key generation");
    let public = key.public_key();

    let mut n = vec![0u8; key.size()];
    public.modulus_bytes(&mut n).unwrap();

    // PKCS#1 v1.5 and PSS both take the same public key shape.
    let mut sig = vec![0u8; key.size()];
    rsa::Pkcs1Sha256::sign(&key, message, &mut sig).unwrap();
    let mut deep = 0;
    for bad in hostile_inputs(&mut rng, sig.len(), 30) {
        if bad.len() == sig.len() {
            deep += 1;
        }
        assert!(
            rsa::Pkcs1Sha256::verify(public, message, &bad).is_err(),
            "rsa pkcs1: a forged signature was accepted"
        );
    }
    for _ in 0..40 {
        let mut bad = sig.clone();
        let at = rng.below(bad.len());
        bad[at] ^= 1 << rng.below(8);
        deep += 1;
        assert!(
            rsa::Pkcs1Sha256::verify(public, message, &bad).is_err(),
            "rsa pkcs1: a mutated signature was accepted"
        );
    }
    assert!(rsa::Pkcs1Sha256::verify(public, message, &sig).is_ok());
    assert!(deep > 60, "too few candidates reached RSA: {deep}");

    let mut psig = vec![0u8; key.size()];
    rsa::PssSha256::sign(&key, message, &mut gen, &mut psig).unwrap();
    for bad in hostile_inputs(&mut rng, psig.len(), 30) {
        assert!(
            rsa::PssSha256::verify(public, message, &bad).is_err(),
            "rsa pss: a forged signature was accepted"
        );
    }
    for _ in 0..40 {
        let mut bad = psig.clone();
        let at = rng.below(bad.len());
        bad[at] ^= 1 << rng.below(8);
        assert!(
            rsa::PssSha256::verify(public, message, &bad).is_err(),
            "rsa pss: a mutated signature was accepted"
        );
    }
    assert!(rsa::PssSha256::verify(public, message, &psig).is_ok());

    // A signature numerically at or above the modulus is invalid rather than a
    // case worth distinguishing, and must not be treated as an internal error.
    assert!(rsa::Pkcs1Sha256::verify(public, message, &n).is_err());
}

/// RSA-OAEP decryption is total on a ciphertext an attacker chooses, and says
/// nothing about why it refused.
///
/// This is the Manger oracle's precondition: every refusal, whatever the
/// ciphertext, is the same error with the same text, and a refusal leaves the
/// output buffer zero. A ciphertext that is not below the modulus, one of the
/// wrong length and one with a flipped bit are all the same refusal. The
/// padding-level distinctions (a leading byte, a label hash, a separator) are
/// unreachable from outside with a random key, so
/// `ic-rsa`'s `each_step_three_check_is_enforced` builds them by hand.
#[test]
fn rsa_oaep_decryption_is_total_and_uniform() {
    use ironcrypto::core_types::ErrorKind;
    let mut rng = Rng::new(0x0aea);
    let mut gen = drbg::Rng::from_entropy(&[0x5du8; 32], b"hostile-input/oaep").unwrap();
    let key = rsa::generate(2048, &mut gen).expect("key generation");
    let public = key.public_key();
    let k = key.size();
    let mut n = vec![0u8; k];
    public.modulus_bytes(&mut n).unwrap();

    macro_rules! hammer {
        ($scheme:ident) => {{
            let max = rsa::$scheme::max_message_len(k);
            let message = b"a transported key, thirty-two by";
            let mut ct = vec![0u8; k];
            rsa::$scheme::encrypt(public, message, b"label", &mut gen, &mut ct).unwrap();
            let mut out = vec![0xa5u8; max];
            let len = rsa::$scheme::decrypt(&key, &ct, b"label", &mut out).unwrap();
            assert_eq!(&out[..len], message);

            // The one refusal every failure must be, text and all.
            let mut want: Option<String> = None;
            let mut refused = |ct: &[u8], label: &[u8], what: &str| {
                let mut out = vec![0xa5u8; max];
                let e = rsa::$scheme::decrypt(&key, ct, label, &mut out)
                    .expect_err(&format!("{}: {what} was accepted", stringify!($scheme)));
                assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{what}");
                assert!(out.iter().all(|b| *b == 0), "{what}: output not cleared");
                let text = format!("{e:?}");
                match &want {
                    Some(w) => assert_eq!(&text, w, "{what}: a different refusal"),
                    None => want = Some(text),
                }
            };
            for bad in hostile_inputs(&mut rng, k, 30) {
                refused(&bad, b"label", "a hostile ciphertext");
            }
            for _ in 0..40 {
                let mut bad = ct.clone();
                let at = rng.below(bad.len());
                bad[at] ^= 1 << rng.below(8);
                refused(&bad, b"label", "a mutated ciphertext");
            }
            refused(&ct, b"other", "the wrong label");
            refused(&ct, b"", "no label");
            refused(&n, b"label", "a ciphertext equal to the modulus");
            let mut above = n.clone();
            above[k - 1] = above[k - 1].wrapping_add(2);
            refused(&above, b"label", "a ciphertext above the modulus");
            // A ciphertext for the other hashes is garbage to this one too.
            rsa::OaepSha384::encrypt(public, message, b"label", &mut gen, &mut ct).unwrap();
            if stringify!($scheme) != "OaepSha384" {
                refused(&ct, b"label", "a ciphertext under another hash");
            }

            // Still working afterwards.
            let mut good = vec![0u8; k];
            rsa::$scheme::encrypt(public, message, b"label", &mut gen, &mut good).unwrap();
            let len = rsa::$scheme::decrypt(&key, &good, b"label", &mut out).unwrap();
            assert_eq!(&out[..len], message);

            // The public bounds are checked, apart from the oracle's refusal.
            assert!(
                rsa::$scheme::encrypt(public, &vec![0u8; max + 1], b"", &mut gen, &mut ct).is_err()
            );
            assert!(rsa::$scheme::decrypt(&key, &good, b"label", &mut out[..max - 1]).is_err());
        }};
    }
    hammer!(OaepSha256);
    hammer!(OaepSha384);
    hammer!(OaepSha512);
}

/// Finite-field Diffie-Hellman refuses every peer key that is not a member of
/// the group's prime-order subgroup, and never panics on the ones that are not
/// even numbers of the right length.
///
/// Every group takes the structured keys that fail the cheap range and length
/// checks, and one in range and outside the subgroup, which only `y^q = 1`
/// catches. The 2048- and 3072-bit groups of each family, RFC 7919's and
/// RFC 3526's, also take random keys, which are in the subgroup half the time
/// and so cannot all be refused; the wider groups do not, since a debug build
/// takes seconds for each exponentiation. The three narrower groups of each
/// family are also shown to accept a genuine key.
#[test]
fn ffdh_peer_keys_are_total_on_hostile_input() {
    use ironcrypto::prelude::{Algorithm, KeyAgreement};
    let mut rng = Rng::new(0xffd4);
    let mut gen = drbg::Rng::from_entropy(&[0x5du8; 32], b"hostile-input/ffdh").unwrap();

    macro_rules! hammer {
        ($scheme:ty, $random:expr, $non_member:expr, $exchange:expr) => {{
            type S = $scheme;
            let k = S::PUBLIC_KEY_LEN;
            let mut sk = vec![0u8; S::PRIVATE_KEY_LEN];
            let mut pk = vec![0u8; k];
            S::generate_key_pair(&mut gen, &mut sk, &mut pk).unwrap();
            let mut peer_sk = vec![0u8; S::PRIVATE_KEY_LEN];
            let mut peer_pk = vec![0u8; k];
            S::generate_key_pair(&mut gen, &mut peer_sk, &mut peer_pk).unwrap();
            let mut out = vec![0u8; k];

            let mut bad: Vec<Vec<u8>> = vec![
                vec![0u8; k],
                vec![0xffu8; k],
                Vec::new(),
                vec![0u8; k - 1],
                vec![0u8; k + 1],
            ];
            let mut one = vec![0u8; k];
            one[k - 1] = 1;
            bad.push(one);
            // The lengths and the cheap boundaries: 0xff.. is above p, and p
            // itself is above p - 2.
            let mut minus_one = vec![0xffu8; k];
            minus_one[k - 1] = 0xfe;
            bad.push(minus_one);
            // A small number that is in range and outside the subgroup: a
            // quadratic non-residue, which Python's `pow(v, (p - 1) // 2, p)`
            // says is not 1 for this prime (3 and 5 and 7 are not all
            // non-residues in every group, so each group names its own).
            let mut non_member = vec![0u8; k];
            non_member[k - 1] = $non_member;
            bad.push(non_member);
            for y in &bad {
                assert!(
                    S::agree(&sk, y, &mut out).is_err(),
                    "{}: a hostile peer key was accepted",
                    S::NAME
                );
                assert!(out.iter().all(|b| *b == 0), "{}: secret written", S::NAME);
            }
            // A hostile private key is refused whatever the peer.
            for x in [
                vec![],
                vec![0u8],
                vec![1u8],
                vec![0u8; k],
                vec![0xffu8; k + 1],
            ] {
                assert!(S::agree(&x, &peer_pk, &mut out).is_err());
                assert!(S::public_key(&x, &mut out).is_err());
            }
            // Random keys are in the subgroup half the time, so they are not
            // all refused. What is asserted is that `agree` and
            // `validate_public_key` give one verdict, that a refusal writes
            // nothing, and that an acceptance writes a secret that is neither
            // 0 nor 1.
            let random: usize = $random;
            for _ in 0..random {
                let mut v = vec![0u8; k];
                rng.fill(&mut v);
                v[0] &= 0x7f;
                out.fill(0);
                let verdict = S::validate_public_key(&v);
                let agreed = S::agree(&sk, &v, &mut out);
                assert_eq!(verdict.is_ok(), agreed.is_ok(), "{}", S::NAME);
                if agreed.is_ok() {
                    assert!(out.iter().any(|b| *b != 0));
                } else {
                    assert!(out.iter().all(|b| *b == 0));
                }
            }
            // The genuine exchange still works (not run for the two widest, whose
            // exchange `ic-rsa`'s tests run).
            if $exchange {
                S::agree(&sk, &peer_pk, &mut out).unwrap();
                let mut theirs = vec![0u8; k];
                S::agree(&peer_sk, &pk, &mut theirs).unwrap();
                assert_eq!(out, theirs);
            }
        }};
    }
    hammer!(rsa::Ffdhe2048, 10, 7, true);
    hammer!(rsa::Ffdhe3072, 1, 5, true);
    hammer!(rsa::Ffdhe4096, 0, 7, true);
    hammer!(rsa::Ffdhe6144, 0, 5, false);
    hammer!(rsa::Ffdhe8192, 0, 5, false);
    // The RFC 3526 groups. In MODP-2048, 3, 5 and 7 are all residues; 11 is
    // the least that is not.
    hammer!(rsa::Modp2048, 10, 11, true);
    hammer!(rsa::Modp3072, 1, 5, true);
    hammer!(rsa::Modp4096, 0, 5, true);
    hammer!(rsa::Modp6144, 0, 5, false);
    hammer!(rsa::Modp8192, 0, 19, false);
}

// ---------------------------------------------------------------------------
// Authenticated decryption
// ---------------------------------------------------------------------------

/// Open must fail on every tampered input, and must not leave plaintext behind.
///
/// The second half matters as much as the first. A caller that ignores the
/// error and reads the buffer anyway is making a mistake, but handing them
/// decrypted-but-unauthenticated bytes makes that mistake maximally dangerous,
/// which is why the AEAD releases nothing on failure.
fn hammer_aead<A: Aead>(rng: &mut Rng, aead: &A, nonce_len: usize) {
    let nonce = vec![0x24u8; nonce_len];
    let aad = b"associated data";
    let plaintext = b"the authentic plaintext".to_vec();

    let mut sealed = plaintext.clone();
    let mut tag = vec![0u8; 16];
    aead.seal_detached(&nonce, aad, &mut sealed, &mut tag)
        .unwrap();

    // The genuine case works.
    let mut opened = sealed.clone();
    aead.open_detached(&nonce, aad, &mut opened, &tag).unwrap();
    assert_eq!(opened, plaintext, "{}: round trip", A::NAME);

    // Every tampered tag must fail.
    for bad_tag in hostile_inputs(rng, tag.len(), 20) {
        let mut buf = sealed.clone();
        if aead.open_detached(&nonce, aad, &mut buf, &bad_tag).is_ok() {
            assert_eq!(bad_tag, tag, "{}: a forged tag was accepted", A::NAME);
        }
    }

    // Tampered ciphertext, tampered nonce, tampered aad.
    for _ in 0..30 {
        let mut buf = sealed.clone();
        let at = rng.below(buf.len());
        buf[at] ^= 1 << rng.below(8);
        assert!(
            aead.open_detached(&nonce, aad, &mut buf, &tag).is_err(),
            "{}: tampered ciphertext opened",
            A::NAME
        );
    }
    let mut buf = sealed.clone();
    let mut other_nonce = nonce.clone();
    other_nonce[0] ^= 1;
    assert!(
        aead.open_detached(&other_nonce, aad, &mut buf, &tag)
            .is_err(),
        "{}: wrong nonce opened",
        A::NAME
    );
    let mut buf = sealed.clone();
    assert!(
        aead.open_detached(&nonce, b"different aad", &mut buf, &tag)
            .is_err(),
        "{}: wrong aad opened",
        A::NAME
    );

    // Nothing plaintext-shaped may be left behind by a failed open.
    let mut buf = sealed.clone();
    let mut wrong = tag.clone();
    wrong[0] ^= 0xff;
    assert!(aead.open_detached(&nonce, aad, &mut buf, &wrong).is_err());
    assert_ne!(
        buf,
        plaintext,
        "{}: a failed open released the plaintext",
        A::NAME
    );

    // Odd nonce lengths must be refused, not silently padded or truncated.
    for len in [0usize, 1, nonce_len - 1, nonce_len + 1, 64] {
        let mut buf = sealed.clone();
        let odd = vec![0x24u8; len];
        if len != nonce_len {
            assert!(
                aead.open_detached(&odd, aad, &mut buf, &tag).is_err(),
                "{}: a {len}-byte nonce was accepted",
                A::NAME
            );
        }
    }
}

/// One hammering target: its ontology id, and the closure that hammers it.
type Target = (&'static str, fn(&mut Rng));

/// Every AEAD this build implements, by ontology id.
///
/// A table rather than a sequence of calls, because
/// [`the_suite_hammers_every_implemented_primitive`] reads the ids from it. Only
/// the 256-bit forms used to be here; the 128- and 192-bit ones share a great
/// deal of code but not the key schedule, and `aes-128-gcm-siv` derives its
/// per-message keys differently again.
static AEADS: &[Target] = &[
    ("aes-128-gcm", |rng| {
        hammer_aead(rng, &cipher::Aes128Gcm::new(&[0x11u8; 16]).unwrap(), 12)
    }),
    ("aes-192-gcm", |rng| {
        hammer_aead(rng, &cipher::Aes192Gcm::new(&[0x11u8; 24]).unwrap(), 12)
    }),
    ("aes-256-gcm", |rng| {
        hammer_aead(rng, &cipher::Aes256Gcm::new(&[0x11u8; 32]).unwrap(), 12)
    }),
    ("chacha20-poly1305", |rng| {
        hammer_aead(
            rng,
            &cipher::ChaCha20Poly1305::new(&[0x22u8; 32]).unwrap(),
            12,
        )
    }),
    ("xchacha20-poly1305", |rng| {
        hammer_aead(
            rng,
            &cipher::XChaCha20Poly1305::new(&[0x22u8; 32]).unwrap(),
            24,
        )
    }),
    ("aes-128-gcm-siv", |rng| {
        hammer_aead(rng, &cipher::Aes128GcmSiv::new(&[0x33u8; 16]).unwrap(), 12)
    }),
    ("aes-256-gcm-siv", |rng| {
        hammer_aead(rng, &cipher::Aes256GcmSiv::new(&[0x33u8; 32]).unwrap(), 12)
    }),
    ("aes-128-ccm", |rng| {
        hammer_aead(rng, &cipher::Aes128Ccm::new(&[0x55u8; 16]).unwrap(), 12)
    }),
    ("aes-192-ccm", |rng| {
        hammer_aead(rng, &cipher::Aes192Ccm::new(&[0x55u8; 24]).unwrap(), 12)
    }),
    ("aes-256-ccm", |rng| {
        hammer_aead(rng, &cipher::Aes256Ccm::new(&[0x55u8; 32]).unwrap(), 12)
    }),
    ("aes-siv-256", |rng| {
        hammer_aead(rng, &cipher::AesSiv256::new(&[0x66u8; 32]).unwrap(), 12)
    }),
    ("aes-siv-384", |rng| {
        hammer_aead(rng, &cipher::AesSiv384::new(&[0x66u8; 48]).unwrap(), 12)
    }),
    ("aes-siv-512", |rng| {
        hammer_aead(rng, &cipher::AesSiv512::new(&[0x66u8; 64]).unwrap(), 12)
    }),
    ("aes-128-ocb3", |rng| {
        hammer_aead(rng, &cipher::Aes128Ocb3::new(&[0x77u8; 16]).unwrap(), 12)
    }),
    ("aes-192-ocb3", |rng| {
        hammer_aead(rng, &cipher::Aes192Ocb3::new(&[0x77u8; 24]).unwrap(), 12)
    }),
    ("aes-256-ocb3", |rng| {
        hammer_aead(rng, &cipher::Aes256Ocb3::new(&[0x77u8; 32]).unwrap(), 12)
    }),
];

/// CCM, SIV and OCB3 take their nonce and tag lengths from the slices they are
/// given, so `hammer_aead`, which holds both fixed, leaves most of their
/// parsing surface alone. Here the lengths are the hostile part: every nonce
/// length from 0 to 20 and every tag length from 0 to 20, over ciphertexts of
/// every shape.
///
/// A shape the standard does not define must be refused; a refused seal must
/// leave its buffer alone; a refused open must leave nothing but zeros; and a
/// seal that succeeds must open. Nothing here may panic.
fn hammer_parameterised<A: Aead>(rng: &mut Rng, aead: &A) {
    for nonce_len in 0..=20usize {
        for tag_len in 0..=20usize {
            let mut nonce = vec![0u8; nonce_len];
            rng.fill(&mut nonce);
            let len = rng.below(70);
            let mut plain = vec![0u8; len];
            rng.fill(&mut plain);

            let mut buf = plain.clone();
            let mut tag = vec![0u8; tag_len];
            match aead.seal_detached(&nonce, b"aad", &mut buf, &mut tag) {
                Ok(()) => {
                    let mut back = buf.clone();
                    aead.open_detached(&nonce, b"aad", &mut back, &tag)
                        .unwrap_or_else(|e| {
                            panic!(
                                "{}: sealed {nonce_len}/{tag_len} and refused: {e:?}",
                                A::NAME
                            )
                        });
                    assert_eq!(back, plain, "{}: {nonce_len}/{tag_len}", A::NAME);
                    // And one changed byte of the tag, whatever its length.
                    if tag_len > 0 {
                        let mut bad = tag.clone();
                        bad[rng.below(tag_len)] ^= 1 << rng.below(8);
                        let mut again = buf.clone();
                        assert!(
                            aead.open_detached(&nonce, b"aad", &mut again, &bad)
                                .is_err(),
                            "{}: {nonce_len}/{tag_len} accepted a changed tag",
                            A::NAME
                        );
                        assert!(again.iter().all(|b| *b == 0), "{}: released", A::NAME);
                    }
                }
                Err(_) => assert_eq!(buf, plain, "{}: a refused seal changed the data", A::NAME),
            }

            // Garbage as a ciphertext and a tag: refused, and wiped.
            let mut junk = vec![0u8; len];
            rng.fill(&mut junk);
            let mut junk_tag = vec![0u8; tag_len];
            rng.fill(&mut junk_tag);
            let mut buf = junk.clone();
            if aead
                .open_detached(&nonce, b"aad", &mut buf, &junk_tag)
                .is_ok()
            {
                // A 4-byte tag guessed at random: 2^-32 per try, and none of
                // these seeds hit it. If one ever does, say so rather than
                // fail on luck.
                assert!(tag_len <= 4, "{}: forged tag accepted", A::NAME);
            } else {
                assert!(buf.iter().all(|b| *b == 0), "{}: released", A::NAME);
            }
        }
    }
}

#[test]
fn parameterised_aeads_refuse_every_shape_the_standard_does_not_define() {
    let mut rng = Rng::new(0x7777);
    hammer_parameterised(&mut rng, &cipher::Aes128Ccm::new(&[0x55u8; 16]).unwrap());
    hammer_parameterised(&mut rng, &cipher::Aes192Ccm::new(&[0x55u8; 24]).unwrap());
    hammer_parameterised(&mut rng, &cipher::Aes256Ccm::new(&[0x55u8; 32]).unwrap());
    hammer_parameterised(&mut rng, &cipher::AesSiv384::new(&[0x66u8; 48]).unwrap());
    hammer_parameterised(&mut rng, &cipher::Aes192Ocb3::new(&[0x77u8; 24]).unwrap());
    hammer_parameterised(&mut rng, &cipher::AesSiv256::new(&[0x66u8; 32]).unwrap());
    hammer_parameterised(&mut rng, &cipher::AesSiv512::new(&[0x66u8; 64]).unwrap());
    hammer_parameterised(&mut rng, &cipher::Aes128Ocb3::new(&[0x77u8; 16]).unwrap());
    hammer_parameterised(&mut rng, &cipher::Aes256Ocb3::new(&[0x77u8; 32]).unwrap());
}

/// XTS has no tag, so nothing can be "forged"; what can go wrong is a length
/// the mode cannot take. Every data-unit length from 0 to 100, every tweak
/// length from 0 to 20, and both directions: no panic, a refusal leaves the
/// data alone, and a unit that encrypts decrypts.
#[test]
fn xts_is_total_on_hostile_lengths() {
    let mut rng = Rng::new(0x8888);
    let mut key = [0u8; 64];
    rng.fill(&mut key);
    let c128 = cipher::Aes128Xts::new(&key[..32]).unwrap();
    let c256 = cipher::Aes256Xts::new(&key).unwrap();
    for data_len in 0..=100usize {
        for tweak_len in 0..=20usize {
            let mut tweak = vec![0u8; tweak_len];
            rng.fill(&mut tweak);
            let mut plain = vec![0u8; data_len];
            rng.fill(&mut plain);
            let valid = data_len >= 16 && tweak_len == 16;

            macro_rules! each {
                ($c:expr) => {{
                    let mut buf = plain.clone();
                    let sealed = $c.encrypt(&tweak, &mut buf);
                    assert_eq!(sealed.is_ok(), valid, "{data_len}/{tweak_len}");
                    if valid {
                        assert_ne!(buf, plain);
                        $c.decrypt(&tweak, &mut buf).unwrap();
                        assert_eq!(buf, plain, "{data_len}/{tweak_len}");
                    } else {
                        assert_eq!(buf, plain, "a refused encrypt changed the data");
                        assert!($c.decrypt(&tweak, &mut buf).is_err());
                        assert_eq!(buf, plain, "a refused decrypt changed the data");
                    }
                }};
            }
            each!(c128);
            each!(c256);
        }
    }
    // Keys of the wrong length, and keys whose halves are equal.
    for len in [0usize, 16, 31, 33, 48, 63, 65] {
        assert!(
            cipher::Aes128Xts::new(&key[..len.min(64)]).is_err(),
            "{len}"
        );
    }
    assert!(cipher::Aes128Xts::new(&[0u8; 32]).is_err());
    assert!(cipher::Aes256Xts::new(&[0xffu8; 64]).is_err());
}

#[test]
fn aead_opening_is_total_and_sound() {
    let mut rng = Rng::new(0x4444);
    for (id, hammer) in AEADS {
        hammer(&mut rng);
        assert!(!id.is_empty());
    }
}

#[test]
fn key_unwrapping_is_total_and_sound() {
    let mut rng = Rng::new(0x5555);
    let kek = [0x44u8; 32];
    let key = [0x55u8; 32];

    let mut wrapped = [0u8; 40];
    cipher::Aes256Kw::wrap(&kek, &key, &mut wrapped).unwrap();
    let mut back = [0u8; 32];
    cipher::Aes256Kw::unwrap(&kek, &wrapped, &mut back).unwrap();
    assert_eq!(back, key);

    // Hostile wrapped blobs, including lengths that are not a multiple of eight.
    for bad in hostile_inputs(&mut rng, wrapped.len(), 40) {
        let mut out = vec![0u8; bad.len().saturating_sub(8)];
        if cipher::Aes256Kw::unwrap(&kek, &bad, &mut out).is_ok() {
            assert_eq!(bad, wrapped, "a forged key wrap was accepted");
        }
    }
    for extra in [1usize, 2, 7, 9] {
        let mut odd = wrapped.to_vec();
        odd.truncate(wrapped.len() - extra.min(wrapped.len()));
        let mut out = vec![0u8; 32];
        assert!(
            cipher::Aes256Kw::unwrap(&kek, &odd, &mut out).is_err(),
            "a wrap of {} bytes was accepted",
            odd.len()
        );
    }

    // And the integrity check really is doing the work.
    for _ in 0..40 {
        let mut bad = wrapped;
        let at = rng.below(bad.len());
        bad[at] ^= 1 << rng.below(8);
        let mut out = [0u8; 32];
        assert!(
            cipher::Aes256Kw::unwrap(&kek, &bad, &mut out).is_err(),
            "a tampered key wrap was accepted"
        );
    }
}

// ---------------------------------------------------------------------------
// Key agreement
// ---------------------------------------------------------------------------

#[test]
fn key_agreement_rejects_hostile_peer_keys() {
    let mut rng = Rng::new(0x6666);

    // X25519 accepts any 32 bytes as a u-coordinate by design, but must refuse
    // the low-order points, which drive the shared secret to zero regardless of
    // the private key.
    let sk = [0x77u8; 32];
    let mut shared = [0u8; 32];
    for bad in hostile_inputs(&mut rng, 32, 30) {
        let _ = ec::X25519::agree(&sk, &bad, &mut shared);
    }
    // RFC 7748 section 6.1: the known small-order u-coordinates.
    for low in [[0u8; 32], {
        let mut v = [0u8; 32];
        v[0] = 1;
        v
    }] {
        assert!(
            ec::X25519::agree(&sk, &low, &mut shared).is_err(),
            "a low-order peer key produced a shared secret"
        );
    }

    // X448 takes any 56 bytes as a u-coordinate too, and refuses the same
    // small-order points: u = 0 and u = 1 (RFC 7748 section 6.2 allows the
    // all-zero check).
    let sk448 = [0x77u8; 56];
    let mut shared448 = [0u8; 56];
    for bad in hostile_inputs(&mut rng, 56, 30) {
        let _ = ec::X448::agree(&sk448, &bad, &mut shared448);
    }
    for low in [[0u8; 56], {
        let mut v = [0u8; 56];
        v[0] = 1;
        v
    }] {
        assert!(
            ec::X448::agree(&sk448, &low, &mut shared448).is_err(),
            "a low-order X448 peer key produced a shared secret"
        );
    }

    // The NIST curves must reject a point that is not on the curve, which is
    // the input that leaks the private scalar a few bits at a time. Each curve
    // validates in its own field arithmetic, so P-256 passing says nothing
    // about the other two: only P-256 was checked here before.
    for (id, hammer) in NIST_AGREEMENTS.iter().chain(OTHER_CURVE_AGREEMENTS) {
        hammer(&mut rng);
        assert!(!id.is_empty());
    }
}

/// Hammer one NIST curve's ECDH with off-curve and perturbed peer keys.
///
/// Generic over the scheme so the three curves are tested by the same code
/// rather than three copies that could drift apart. `SCALAR` and `POINT` are
/// the curve's byte widths, which differ per curve and so cannot be inferred.
fn hammer_ecdh<A, const SCALAR: usize, const POINT: usize>(rng: &mut Rng, seed: u8)
where
    A: KeyAgreement,
{
    let mut sk = [seed; SCALAR];
    // The top byte is cleared so the scalar is comfortably below the group
    // order on every curve, P-521 included, where only the low bit of the top
    // byte is available.
    sk[0] = 0;

    let mut good = [0u8; POINT];
    A::public_key(&sk, &mut good).unwrap();
    let mut out = [0u8; SCALAR];
    assert!(
        A::agree(&sk, &good, &mut out).is_ok(),
        "the genuine case must work, or nothing below tests anything"
    );

    for bad in hostile_inputs(rng, POINT, 40) {
        assert!(
            A::agree(&sk, &bad, &mut out).is_err(),
            "an off-curve peer key was accepted"
        );
    }

    // Points whose coordinates are individually in range but which do not
    // satisfy the curve equation. The leading byte is left alone so the point
    // still claims to be uncompressed and gets past the cheap check.
    for _ in 0..40 {
        let mut bad = good;
        let at = 1 + rng.below(POINT - 1);
        bad[at] ^= 1 << rng.below(8);
        assert!(
            A::agree(&sk, &bad, &mut out).is_err(),
            "a perturbed peer key was accepted"
        );
    }
}

/// Every NIST-curve key agreement this build implements, by ontology id.
static NIST_AGREEMENTS: &[Target] = &[
    ("ecdh-p256", |rng| {
        hammer_ecdh::<ec::p256::EcdhP256, 32, 65>(rng, 5)
    }),
    ("ecdh-p384", |rng| {
        hammer_ecdh::<ec::p384::EcdhP384, 48, 97>(rng, 7)
    }),
    ("ecdh-p521", |rng| {
        hammer_ecdh::<ec::p521::EcdhP521, 66, 133>(rng, 9)
    }),
];

/// The same for secp256k1 and the Brainpool r1 curves: point decoding and the
/// on-curve check are what an invalid-curve attack on any of them has to get
/// past, and each curve validates in its own field.
static OTHER_CURVE_AGREEMENTS: &[Target] = &[
    ("ecdh-secp256k1", |rng| {
        hammer_ecdh::<ec::secp256k1::EcdhSecp256k1, 32, 65>(rng, 5)
    }),
    ("ecdh-brainpoolp256r1", |rng| {
        hammer_ecdh::<ec::brainpool::p256r1::EcdhBrainpoolP256r1, 32, 65>(rng, 6)
    }),
    ("ecdh-brainpoolp384r1", |rng| {
        hammer_ecdh::<ec::brainpool::p384r1::EcdhBrainpoolP384r1, 48, 97>(rng, 7)
    }),
    ("ecdh-brainpoolp512r1", |rng| {
        hammer_ecdh::<ec::brainpool::p512r1::EcdhBrainpoolP512r1, 64, 129>(rng, 8)
    }),
];

// ---------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------

/// Primitives hardened somewhere other than this file.
///
/// Each is named with where its own hostile-input suite lives, so this is a
/// pointer rather than an exemption. Anything added here without one is being
/// excused, which is the thing this test exists to prevent.
static COVERED_ELSEWHERE: &[(&str, &str)] = &[
    // The verifier was fuzzed as it was written; see the module doc there for
    // the same three properties this file argues.
    ("ml-dsa-65", "ic-mldsa/tests/robustness.rs"),
    ("ml-dsa-44", "ic-mldsa/tests/robustness.rs"),
    ("ml-dsa-87", "ic-mldsa/tests/robustness.rs"),
    // The RSA signature schemes share one public key shape and one parser, and
    // `rsa_verification_is_total_and_sound` hammers it through both paddings
    // at all three digest sizes.
    ("rsa-pkcs1-sha384", "rsa_verification_is_total_and_sound"),
    ("rsa-pkcs1-sha512", "rsa_verification_is_total_and_sound"),
    ("rsa-pss-sha384", "rsa_verification_is_total_and_sound"),
    ("rsa-pss-sha512", "rsa_verification_is_total_and_sound"),
];

/// Everything this file hammers, by ontology id.
fn hammered_here() -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = Vec::new();
    ids.extend(AEADS.iter().map(|(id, _)| *id));
    ids.extend(NIST_AGREEMENTS.iter().map(|(id, _)| *id));
    ids.extend(OTHER_CURVE_AGREEMENTS.iter().map(|(id, _)| *id));
    // Named individually because their hammering is not table-driven: each
    // needs a differently shaped key and signature.
    ids.extend([
        "ecdsa-p256-sha256",
        "ecdsa-p384-sha384",
        "ecdsa-p521-sha512",
        "ecdsa-secp256k1-sha256",
        "ecdsa-brainpoolp256r1-sha256",
        "ecdsa-brainpoolp384r1-sha384",
        "ecdsa-brainpoolp512r1-sha512",
        "ed25519",
        "ed448",
        "mldsa44-ed25519-sha512",
        "mldsa65-ed25519-sha512",
        "mldsa87-ed448-shake256",
        "mldsa87-ecdsa-p384-sha512",
        "rsa-pkcs1-sha256",
        "rsa-pss-sha256",
        "rsa-oaep-sha256",
        "rsa-oaep-sha384",
        "rsa-oaep-sha512",
        "ffdhe2048",
        "ffdhe3072",
        "ffdhe4096",
        "ffdhe6144",
        "ffdhe8192",
        "modp-2048",
        "modp-3072",
        "modp-4096",
        "modp-6144",
        "modp-8192",
        "x25519",
        "x448",
        "ml-kem-768",
        "ml-kem-512",
        "ml-kem-1024",
        "hpke-x25519-sha256",
        "hpke-p256-sha256",
        "hpke-p384-sha384",
        "hpke-mlkem1024-p384",
        "hpke-ml-kem-1024",
        "hpke-x-wing",
        "hpke-mlkem768-p256",
        "hpke-ml-kem-768",
        "hpke-ml-kem-512",
        "x-wing",
        "mlkem1024-p384",
        "mlkem768-p256",
        "frodokem-1344-shake",
        "frodokem-1344-aes",
        "frodokem-640-shake",
        "frodokem-640-aes",
        "frodokem-976-shake",
        "frodokem-976-aes",
        "efrodokem-640-shake",
        "efrodokem-640-aes",
        "efrodokem-976-shake",
        "efrodokem-976-aes",
        "efrodokem-1344-shake",
        "efrodokem-1344-aes",
        "mlkem1024-frodokem1344-ecdh-p384",
        "mlkem768-ecdh-p256-sha3-256",
        "mlkem768-ecdh-p384-sha3-256",
        "mlkem1024-ecdh-p384-sha3-256",
        "mlkem1024-ecdh-p521-sha3-256",
        "hss-lms",
        "xmss",
        "slh-dsa",
        "passphrase-seal",
        "pkcs8-pbes2",
        "cose-sign1",
        "rfc3161-tst",
        "oprf-p256-sha256",
        "opaque-3dh-p256",
        "chacha20-poly1305-openssh",
        "ic-ratchet-cnsa2",
        "ic-ratchet-pqxdh-triple",
    ]);
    ids
}

/// Everything ic-ratchet parses comes from the other side or from storage:
/// envelopes, bundles, mailbox keys, sealed envelopes, provisioning messages
/// and state blobs. Random bytes of every length up to a few kilobytes, and
/// valid messages changed one byte at a time, end in an error: never a
/// panic, never a plaintext.
#[test]
fn ratchet_inputs_fail_closed() {
    for suite in ironcrypto::ratchet::Suite::PREFERENCE {
        ratchet_inputs_fail_closed_in(suite);
    }
}

fn ratchet_inputs_fail_closed_in(suite: ironcrypto::ratchet::Suite) {
    use ironcrypto::ratchet::{
        self, provision, sealed, DeviceId, IdentityPublic, IdentitySet, MailboxPublic,
        PrekeyBundle, PrekeyStore, Session, SoftwareIdentity, StateKey,
    };
    let mut rng = drbg::Rng::from_entropy(&[0x61u8; 32], b"hostile ratchet").unwrap();
    let key = StateKey::generate(&mut rng).unwrap();
    let alice_keys = SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
    let bob_keys = SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
    let alice = alice_keys.identity(&mut rng).unwrap();
    let bob = bob_keys.identity(&mut rng).unwrap();
    let mut store = PrekeyStore::with_suite(suite, DeviceId::new(1).unwrap());
    store.generate_signed_prekey(&bob, &mut rng).unwrap();
    store.generate_one_time_prekeys(&bob, 2, &mut rng).unwrap();
    store.generate_kem_prekeys(&bob, 2, &mut rng).unwrap();
    store
        .generate_last_resort_kem_prekey(&bob, &mut rng)
        .unwrap();
    store.generate_mailbox_key(&bob, &mut rng).unwrap();
    let bundle = store.bundle(bob.public(), true).unwrap();
    let mut a = Session::initiate(&alice, DeviceId::new(1).unwrap(), &bundle, &mut rng).unwrap();
    let first = a
        .encrypt(b"hi", &mut rng)
        .unwrap()
        .commit(&key, |_| Ok::<(), ()>(()))
        .unwrap();
    let mailbox = store.publication(bob.public()).mailbox.unwrap();
    let sealed_first = sealed::seal(&mailbox, &a, b"", &first, &mut rng).unwrap();
    let store_blob = store.to_blob(&key, &mut rng).unwrap();
    let (mut b, _) = Session::accept(&bob, &mut store, &first, &mut rng)
        .unwrap()
        .commit(&key, |_, _| Ok::<(), ()>(()))
        .unwrap();
    let reply = b
        .encrypt(b"r", &mut rng)
        .unwrap()
        .commit(&key, |_| Ok::<(), ()>(()))
        .unwrap();
    let session_blob = b.to_blob(&key, &mut rng).unwrap();
    let (secret, offer) = provision::offer(&mut rng).unwrap();
    let payload = provision::ProvisioningPayload {
        identity_secret: ratchet::SecretBytes::from_slice(&[1; 64]),
        device: DeviceId::new(2).unwrap(),
        app_data: ratchet::SecretBytes::from_slice(b""),
    };
    let (prov, _) =
        provision::provision(&offer.qr(), offer.key_bytes(), &payload, &mut rng).unwrap();
    let bundle_bytes = bundle.to_bytes();
    let set_bytes = {
        let other_suite = ratchet::Suite::PREFERENCE
            .into_iter()
            .find(|s| *s != suite)
            .unwrap();
        let other = SoftwareIdentity::generate_suite(other_suite, &mut rng).unwrap();
        let other = other.identity(&mut rng).unwrap();
        IdentitySet::sign(&[&alice, &other], &mut rng)
            .unwrap()
            .to_bytes()
    };

    // Every parser on random bytes.
    let parse_all = |bytes: &[u8], a: &mut Session, rng: &mut drbg::Rng| {
        let _ = ratchet::classify(bytes);
        assert!(a.decrypt(bytes, rng).is_err());
        let mut s = PrekeyStore::from_blob(&key, &store_blob).unwrap();
        assert!(Session::accept(&bob, &mut s, bytes, rng).is_err());
        assert!(PrekeyBundle::from_bytes(bytes).is_err() || bytes == bundle_bytes.as_slice());
        let _ = MailboxPublic::from_bytes(bytes);
        let _ = IdentityPublic::from_bytes(bytes);
        assert!(IdentitySet::parse(bytes).is_err() || bytes == set_bytes.as_slice());
        assert!(sealed::open(&store, bob.public(), bytes).is_err());
        assert!(Session::from_blob(&key, bytes).is_err());
        assert!(PrekeyStore::from_blob(&key, bytes).is_err());
        assert!(provision::provision(bytes, bytes, &payload, rng).is_err());
    };
    for len in (0..4200).step_by(37) {
        let mut bytes = vec![0u8; len];
        rng.fill(&mut bytes).unwrap();
        if len > 3 {
            // Past the magic, suite and kind bytes, so the deeper parsers are
            // reached; both suite codes and both kinds.
            bytes[0] = 0xc1;
            bytes[1] = 1 + ((len / 37) % 2) as u8;
            bytes[2] = 1 + (len % 2) as u8;
        }
        parse_all(&bytes, &mut a, &mut rng);
    }

    // Valid inputs, one byte changed at a time.
    for i in (0..reply.len()).step_by(3) {
        let mut t = reply.clone();
        t[i] ^= 0x20;
        assert!(a.decrypt(&t, &mut rng).is_err(), "reply byte {i}");
    }
    for i in (0..sealed_first.len()).step_by(41) {
        let mut t = sealed_first.clone();
        t[i] ^= 0x20;
        assert!(
            sealed::open(&store, bob.public(), &t).is_err(),
            "sealed byte {i}"
        );
    }
    for i in (0..session_blob.len()).step_by(17) {
        let mut t = session_blob.clone();
        t[i] ^= 0x20;
        assert!(Session::from_blob(&key, &t).is_err(), "blob byte {i}");
    }
    for i in (0..bundle_bytes.len()).step_by(29) {
        let mut t = bundle_bytes.clone();
        t[i] ^= 0x20;
        if let Ok(parsed) = PrekeyBundle::from_bytes(&t) {
            assert!(
                Session::initiate(&alice, DeviceId::new(1).unwrap(), &parsed, &mut rng).is_err(),
                "bundle byte {i}"
            );
        }
    }
    for i in (0..set_bytes.len()).step_by(7) {
        let mut t = set_bytes.clone();
        t[i] ^= 0x20;
        assert!(IdentitySet::parse(&t).is_err(), "set byte {i}");
    }
    let mut t = prov.clone();
    t[100] ^= 1;
    assert!(secret.open(&t).is_err());
    // And the untouched reply still opens: nothing above changed the session.
    assert_eq!(
        &*a.decrypt(&reply, &mut rng)
            .unwrap()
            .commit(&key, |_| Ok::<(), ()>(()))
            .unwrap(),
        b"r"
    );
}

/// Every OPAQUE message comes from the other side. Each byte of KE1, KE2
/// and KE3 changed in turn ends the login in an error, never a panic and
/// never a key.
#[test]
fn opaque_messages_fail_closed() {
    use ironcrypto::hpke::opaque::{self, IdentityKsf, ServerSetup};
    let mut draw = ironcrypto::drbg::Rng::from_entropy(&[0x52u8; 32], b"hostile opaque").unwrap();
    let setup = ServerSetup::generate(&mut draw).unwrap();
    let (state, request) = opaque::registration_start(b"pw", &mut draw).unwrap();
    let response = setup.registration_response(&request, b"id").unwrap();
    let (record, _) = opaque::registration_finish(
        &IdentityKsf,
        &state,
        b"pw",
        &response,
        None,
        None,
        &mut draw,
    )
    .unwrap();
    let (client, ke1) = opaque::login_start(b"pw", &mut draw).unwrap();
    let (pending, ke2) = setup
        .login_respond(&record, b"id", &ke1, None, None, b"", &mut draw)
        .unwrap();
    let (ke3, _, _) = client
        .finish(&IdentityKsf, b"pw", &ke2, None, None, b"")
        .unwrap();
    pending.finish(&ke3).unwrap();

    for i in 0..ke1.len() {
        let mut bad = ke1;
        bad[i] ^= 0x40;
        // The server may refuse at once or answer; a client holding the
        // original state must then fail.
        let (client, _) = opaque::login_start(b"pw", &mut draw).unwrap();
        if let Ok((_, ke2)) = setup.login_respond(&record, b"id", &bad, None, None, b"", &mut draw)
        {
            assert!(
                client
                    .finish(&IdentityKsf, b"pw", &ke2, None, None, b"")
                    .is_err(),
                "KE1 byte {i}"
            );
        }
    }
    for i in 0..ke2.len() {
        let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x53u8; 32], b"replay").unwrap();
        let (client, ke1) = opaque::login_start(b"pw", &mut rng).unwrap();
        let (_, mut ke2) = setup
            .login_respond(&record, b"id", &ke1, None, None, b"", &mut rng)
            .unwrap();
        ke2[i] ^= 0x40;
        assert!(
            client
                .finish(&IdentityKsf, b"pw", &ke2, None, None, b"")
                .is_err(),
            "KE2 byte {i}"
        );
    }
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x54u8; 32], b"ke3").unwrap();
    for i in 0..ke3.len() {
        let (client, ke1) = opaque::login_start(b"pw", &mut rng).unwrap();
        let (pending, ke2) = setup
            .login_respond(&record, b"id", &ke1, None, None, b"", &mut rng)
            .unwrap();
        let (mut ke3, _, _) = client
            .finish(&IdentityKsf, b"pw", &ke2, None, None, b"")
            .unwrap();
        ke3[i] ^= 0x40;
        assert!(pending.finish(&ke3).is_err(), "KE3 byte {i}");
    }
}

/// Every OPRF message is a point someone else chose. Random 33-byte
/// strings, mutated real elements, and changed proofs are refused, never
/// panicking, and a changed element never finalizes to the real output.
#[test]
fn oprf_messages_are_validated() {
    use ironcrypto::ec::oprf::{blind, finalize, Mode, ServerKey, ELEMENT_LEN};
    let mut rng = Rng::new(0x0bf1);
    let mut draw = ironcrypto::drbg::Rng::from_entropy(&[0x51u8; 32], b"hostile oprf").unwrap();
    for mode in [Mode::Oprf, Mode::Voprf, Mode::Poprf] {
        let key = ServerKey::generate(mode, &mut draw).unwrap();
        let info: &[u8] = if mode == Mode::Poprf { b"user 7" } else { b"" };
        let pk = key.public_key();
        let (state, blinded) = blind(mode, b"input", info, Some(&pk), &mut draw).unwrap();
        let (evaluated, proof) = key.blind_evaluate(&blinded, info, &mut draw).unwrap();
        let good = finalize(b"input", info, &state, &blinded, &evaluated, proof.as_ref()).unwrap();
        for _ in 0..200 {
            let mut junk = [0u8; ELEMENT_LEN];
            for b in junk.iter_mut() {
                *b = rng.byte();
            }
            let _ = key.blind_evaluate(&junk, info, &mut draw);
            let mut e = evaluated;
            e[1 + rng.below(32)] ^= 1 << rng.below(8);
            if let Ok(out) = finalize(b"input", info, &state, &blinded, &e, proof.as_ref()) {
                assert_ne!(
                    out, good,
                    "{mode:?}: a changed element gave the real output"
                );
            }
        }
        if let Some(mut p) = proof {
            p[rng.below(64)] ^= 1;
            assert!(finalize(b"input", info, &state, &blinded, &evaluated, Some(&p)).is_err());
        }
    }
}

/// A passphrase container is read from storage someone else may have
/// written. Whatever it holds, `open` returns an error rather than panicking,
/// refuses a malformed or out-of-limits header before deriving anything, and
/// opens a changed container to nothing.
///
/// Derivation is the expensive part, at 38 MiB of Argon2 a try, so the
/// random inputs are shaped to be refused before it, and only three
/// tamperings pay for one.
#[test]
fn passphrase_opening_is_total_and_sound() {
    use ironcrypto::kdf::passphrase::{self, HEADER_LEN, OVERHEAD};
    let mut rng = Rng::new(0x9a55);
    let floor = kdf::Argon2Params {
        memory_kib: passphrase::MIN_MEMORY_KIB,
        passes: 2,
        lanes: 1,
    };
    let mut draw = ironcrypto::drbg::Rng::from_entropy(&[0x77u8; 32], b"hostile").unwrap();
    let mut sealed = [0u8; 32 + OVERHEAD];
    passphrase::seal(b"pw", &floor, &mut draw, &[0x11u8; 32], &mut sealed).unwrap();
    let mut out = [0u8; 256];

    // Random bytes, at random lengths: almost all fail on the magic.
    for _ in 0..500 {
        let len = rng.below(200);
        let junk: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        assert!(passphrase::open(b"pw", &junk, &mut out).is_err());
    }
    // Every truncation of a real container is too short or fails its tag;
    // the ones too short to hold a header and a tag cost nothing.
    for len in 0..OVERHEAD {
        let err = passphrase::open(b"pw", &sealed[..len], &mut out).unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::MalformedEncoding, "{len}");
    }
    // Parameters past the ceiling, as a hostile writer would set them to
    // force an allocation, are refused before anything is derived: this loop
    // would take hours if they were not.
    for _ in 0..200 {
        let mut c = sealed;
        let field = 7 + 4 * rng.below(3);
        let big = match field {
            7 => passphrase::MAX_MEMORY_KIB + 1 + (rng.byte() as u32) * 1_000_000,
            11 => passphrase::MAX_PASSES + 1 + rng.byte() as u32 * 1_000_000,
            _ => passphrase::MAX_LANES + 1 + rng.byte() as u32,
        };
        c[field..field + 4].copy_from_slice(&big.to_be_bytes());
        let err = passphrase::open(b"pw", &c, &mut out).unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::InvalidParameter);
    }
    // One changed byte in the salt, the ciphertext and the tag: each derives,
    // and each fails as authentication, releasing nothing.
    for at in [HEADER_LEN - 30, HEADER_LEN + 5, sealed.len() - 1] {
        let mut c = sealed;
        c[at] ^= 1 << rng.below(8);
        let mut back = [0xaau8; 32];
        let err = passphrase::open(b"pw", &c, &mut back).unwrap_err();
        assert_eq!(
            err.kind(),
            ic_core::ErrorKind::AuthenticationFailed,
            "byte {at}"
        );
        assert_eq!(back, [0u8; 32], "byte {at}: released");
    }
}

/// An encrypted key file is read from storage someone else may have written.
/// Whatever it holds, decryption returns an error rather than panicking,
/// refuses a malformed structure or an iteration count out of range before
/// deriving anything, and leaves no plaintext behind when it refuses.
///
/// A derivation costs 600 000 HMAC iterations, so the random inputs are shaped
/// to be refused before it, and one tampering pays for one.
#[test]
fn pkcs8_pbes2_decryption_is_total_and_sound() {
    use pkix::{pbes2, PrivateKeyInfo};
    let mut rng = Rng::new(0x9b2e);
    let mut draw = ironcrypto::drbg::Rng::from_entropy(&[0x78u8; 32], b"hostile").unwrap();
    let key = PrivateKeyInfo::Ed25519(&[0x42u8; 32]);
    let mut enc = [0u8; pbes2::encrypted_len(48)];
    let len = key
        .to_encrypted_der(b"pw", pbes2::MIN_ITERATIONS, &mut draw, &mut enc)
        .unwrap();
    let enc = &enc[..len];
    let mut out = [0u8; 256];

    for _ in 0..500 {
        let n = rng.below(200);
        let junk: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        assert!(pbes2::decrypt(&junk, b"pw", &mut out).is_err());
    }
    // Every truncation breaks the outer length, and is refused unread.
    for n in 0..len {
        let err = pbes2::decrypt(&enc[..n], b"pw", &mut out).unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::MalformedEncoding, "{n}");
    }
    // The iteration count, at bytes 53..56 for a three-byte INTEGER, dropped
    // under the floor: refused before deriving, or this loop would take most
    // of an hour.
    assert_eq!(&enc[51..53], &[0x02, 0x03]);
    for _ in 0..100 {
        let mut c = enc.to_vec();
        c[53] = 1 + rng.byte() % 8; // at most 0x08ffff, under 600 000
        c[54] = rng.byte();
        let err = pbes2::decrypt(&c, b"pw", &mut out).unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::InvalidParameter);
    }
    // One changed byte in the padding block's predecessor: it derives, fails,
    // and releases nothing.
    let mut c = enc.to_vec();
    c[len - 17] ^= 1;
    let mut back = [0xaau8; 64];
    assert!(PrivateKeyInfo::from_encrypted_der(&c, b"pw", &mut back).is_err());
    assert_eq!(back, [0u8; 64], "released");
}

/// COSE_Sign1 from the other side: random bytes, CBOR-shaped junk, every
/// truncation and every one-byte change of a valid message. Nothing panics,
/// nothing that is not the message verifies as it, and a change to the
/// signed part never verifies at all.
#[test]
fn cose_sign1_verification_is_total_and_sound() {
    use ironcrypto::sig::cose::{self, Algorithm, Label, Sign1, Sign1Builder, Value};
    use ironcrypto::sig::{PublicKey, SoftwareSigner};
    let mut rng = Rng::new(0xc05e);
    let mut draw = ironcrypto::drbg::Rng::from_entropy(&[0x3cu8; 32], b"hostile cose").unwrap();
    let mut pkcs8 = [0u8; 64];
    let n = pkix::PrivateKeyInfo::Ed25519(&[0x24u8; 32])
        .to_der(&mut pkcs8)
        .unwrap();
    let signer = SoftwareSigner::from_pkcs8(&pkcs8[..n]).unwrap();
    let key = PublicKey::from_spki(ic_core::sig::Signer::public_key(&signer)).unwrap();
    let chain: &[&[u8]] = &[b"leaf", b"ca"];
    let signed = Sign1Builder::new(Algorithm::EdDsa)
        .x5chain(chain)
        .unprotected(Label::Text("sigTst2"), Value::Bytes(b"token"))
        .sign(b"payload", &signer, &mut draw)
        .unwrap();
    cose::verify1(&signed, None, b"", &key).unwrap();
    let protected = Sign1::parse(&signed).unwrap().protected_bytes().to_vec();

    for junk in hostile_inputs(&mut rng, 120, 300) {
        assert!(cose::verify1(&junk, None, b"", &key).is_err());
        assert!(cose::verify1(&junk, Some(b"payload"), b"", &key).is_err());
    }
    // Junk behind a COSE_Sign1's own opening bytes, so the reader gets past
    // the tag and the array.
    for _ in 0..2000 {
        let mut m = signed[..2 + rng.below(signed.len() - 2)].to_vec();
        let extra = rng.below(40);
        m.extend((0..extra).map(|_| rng.byte()));
        assert!(cose::verify1(&m, None, b"", &key).is_err());
    }
    for n in 0..signed.len() {
        assert!(cose::verify1(&signed[..n], None, b"", &key).is_err(), "{n}");
    }
    for i in 0..signed.len() {
        for _ in 0..4 {
            let mut m = signed.clone();
            m[i] ^= 1 + rng.byte() % 255;
            if let Ok(v) = cose::verify1(&m, None, b"", &key) {
                // Only the unprotected header is outside the signature.
                assert_eq!(v.message().protected_bytes(), &protected[..]);
                assert_eq!(v.payload(), Some(&b"payload"[..]));
            }
        }
    }
}

/// RFC 3161 tokens from the other side: random bytes, DER-shaped junk,
/// every truncation and one-byte changes throughout a token OpenSSL issued.
/// Nothing panics, and a change that verifies changed nothing the TSA
/// signed: only the SignedData's digestAlgorithms is outside the signature.
#[test]
fn rfc3161_tst_verification_is_total_and_sound() {
    use ironcrypto::sig::tsp::{self, VerifyOptions};
    let Some(file) = ic_vectors::VectorFile::load_or_report("rfc3161-tst") else {
        return;
    };
    let mut rng = Rng::new(0x3161);
    let opts = VerifyOptions::default();
    for case in file.cases.iter().filter(|c| c["kind"] == "token") {
        if cfg!(ic_approved_only) && case["name"] == "ed25519" {
            continue;
        }
        let token = ic_vectors::hex_field(case, "token");
        let data = ic_vectors::hex_field(case, "data");
        let cert = ic_vectors::hex_field(case, "tsa_cert");
        let opts = VerifyOptions {
            tsa_certificate: (case["cert_included"] == "false").then_some(&cert[..]),
            ..opts
        };
        let good = tsp::verify(&token, &data, &opts);
        for junk in hostile_inputs(&mut rng, 120, 60) {
            assert!(tsp::verify(&junk, &data, &opts).is_err());
            let _ = ironcrypto::pkix::tsp::TimeStampToken::parse(&junk);
            let _ = ironcrypto::pkix::tsp::Certificate::parse(&junk);
            let _ = tsp::check_time_stamping_eku(&junk);
        }
        // Junk behind the token's own opening bytes.
        for _ in 0..300 {
            let mut m = token[..2 + rng.below(token.len() - 2)].to_vec();
            let extra = rng.below(40);
            m.extend((0..extra).map(|_| rng.byte()));
            assert!(tsp::verify(&m, &data, &opts).is_err());
        }
        for n in (0..token.len()).step_by(7) {
            assert!(tsp::verify(&token[..n], &data, &opts).is_err(), "{n}");
        }
        let Ok(good) = good else {
            continue; // the ESSCertID-only token: unsupported throughout
        };
        for i in 0..token.len() {
            let mut m = token.clone();
            m[i] ^= 1 + rng.byte() % 255;
            if let Ok(v) = tsp::verify(&m, &data, &opts) {
                assert_eq!(v.tst_info, good.tst_info, "{i}");
                assert_eq!(v.tsa_cert_der, good.tsa_cert_der, "{i}");
            }
        }
    }
}

/// Every implemented algorithm that parses attacker-chosen bytes must be
/// hammered by this suite or name where it is hammered instead.
///
/// The doc at the top of this file says the suite exists "so that adding an
/// algorithm without hardening it is visible rather than merely possible".
/// Nothing made it visible. The targets were written out by hand, and six had
/// drifted out of coverage by the time anyone looked: the 128- and 192-bit
/// AEADs, `aes-128-gcm-siv`, ECDSA on P-521, and ECDH on P-384 and P-521.
///
/// P-521 was the one worth having. Its field arithmetic is the awkward case --
/// 521 bits is no multiple of a limb, so the top limb is partly used and every
/// reduction has to account for it -- and it had no hostile coverage at either
/// level.
///
/// The ontology knows what this build implements, which makes it the thing to
/// ask. A class is listed here when its inputs come from whoever is on the
/// other side of the exchange.
#[test]
fn the_suite_hammers_every_implemented_primitive() {
    // Classes whose parsing surface an attacker reaches directly: a signature
    // to verify, a sealed message to open, a peer's key, a ciphertext to
    // decapsulate.
    const EXPOSED: &[&str] = &[
        "aead",
        "signature",
        "kem",
        "key-agreement",
        "password-encryption",
        "oprf",
        "pake",
        "secure-messaging",
        "signed-message",
    ];

    let hammered = hammered_here();
    let excused: Vec<&str> = COVERED_ELSEWHERE.iter().map(|(id, _)| *id).collect();

    let mut owed = 0;
    let mut missing: Vec<&str> = Vec::new();
    for e in ic_ontology::all() {
        if !EXPOSED.contains(&e.class.id()) {
            continue;
        }
        // `experimental` counts: an implementation nobody has checked against a
        // second one is not a reason to leave its parser unhammered. `planned`
        // and `excluded` do not, since there is no code to hammer.
        if !matches!(
            e.status,
            ic_ontology::ImplStatus::Available | ic_ontology::ImplStatus::Experimental
        ) {
            continue;
        }
        owed += 1;
        if !hammered.contains(&e.id) && !excused.contains(&e.id) {
            missing.push(e.id);
        }
    }

    assert!(
        missing.is_empty(),
        "these parse attacker-chosen bytes and nothing hammers them: {missing:?}"
    );

    // Floors. The loop above passes trivially if the ontology returns nothing,
    // or if every entry turns out to be excused rather than tested.
    assert!(
        owed > 15,
        "only {owed} implemented primitives found; the ontology query is wrong"
    );
    assert!(
        hammered.len() >= owed - excused.len(),
        "more primitives are excused than tested"
    );

    // Nothing may be excused that is not implemented, and nothing may be listed
    // as hammered that does not exist -- either would be a stale entry quietly
    // widening the exemption.
    for (id, where_) in COVERED_ELSEWHERE {
        assert!(
            ic_ontology::get(id).is_some(),
            "{id} is excused but is not in the ontology"
        );
        assert!(!where_.is_empty(), "{id} is excused without saying where");
    }
    for id in &hammered {
        assert!(
            ic_ontology::get(id).is_some(),
            "{id} is claimed as hammered but is not in the ontology"
        );
    }
}

// ---------------------------------------------------------------------------
// Parsers and the KEM
// ---------------------------------------------------------------------------

#[test]
fn key_parsing_is_total() {
    let mut rng = Rng::new(0x7777);
    for len in [0usize, 1, 16, 64, 91, 294, 1200] {
        for candidate in hostile_inputs(&mut rng, len, 12) {
            // Every one of these must return rather than panic. Whether it
            // parses is the parser's business; that it returns is this test's.
            let _ = pkix::PublicKeyInfo::from_der(&candidate);
            let _ = pkix::PrivateKeyInfo::from_der(&candidate);
            let mut der = vec![0u8; candidate.len() + 64];
            let _ = pkix::pem::decode("PUBLIC KEY", &candidate, &mut der);
            let _ = pkix::pem::decode("PRIVATE KEY", &candidate, &mut der);
        }
    }
}

#[test]
fn decapsulation_survives_hostile_ciphertexts() {
    let mut rng = Rng::new(0x8888);
    let mut drbg = drbg::Rng::from_entropy(&[0x9au8; 32], b"hostile-input").unwrap();
    let mut ek = [0u8; mlkem::kem::ENCAPS_KEY_LEN];
    let mut dk = [0u8; mlkem::kem::DECAPS_KEY_LEN];
    mlkem::MlKem768::keygen(&mut drbg, &mut ek, &mut dk).unwrap();

    let mut secret = [0u8; mlkem::kem::SHARED_SECRET_LEN];
    for _ in 0..40 {
        let mut ct = [0u8; mlkem::kem::CIPHERTEXT_LEN];
        rng.fill(&mut ct);
        // Implicit rejection: this must succeed and return a pseudorandom
        // secret, never an error. The facade-level test exists because that
        // contract is easy to break from outside the crate that states it.
        mlkem::MlKem768::decapsulate(&dk, &ct, &mut secret)
            .expect("decapsulation must never fail on a ciphertext");
    }

    // A malformed encapsulation key, by contrast, is refused.
    let mut bad_ek = ek;
    bad_ek[0] = 0xff;
    bad_ek[1] = 0xff;
    let mut ct = [0u8; mlkem::kem::CIPHERTEXT_LEN];
    assert!(
        mlkem::MlKem768::encapsulate(&mut drbg, &bad_ek, &mut ct, &mut secret).is_err(),
        "a non-canonical encapsulation key was accepted"
    );
}

/// The same contract for the other two ML-KEM parameter sets: hostile
/// ciphertexts decapsulate to a pseudorandom secret and never an error, and a
/// non-canonical encapsulation key is refused.
macro_rules! decapsulation_survives {
    ($test:ident, $module:ident, $ty:ident, $seed:literal) => {
        #[test]
        fn $test() {
            let mut rng = Rng::new($seed);
            let mut drbg = drbg::Rng::from_entropy(&[0x9au8; 32], b"hostile-input").unwrap();
            let mut ek = [0u8; mlkem::$module::ENCAPS_KEY_LEN];
            let mut dk = [0u8; mlkem::$module::DECAPS_KEY_LEN];
            mlkem::$ty::keygen(&mut drbg, &mut ek, &mut dk).unwrap();

            let mut secret = [0u8; mlkem::$module::SHARED_SECRET_LEN];
            for _ in 0..40 {
                let mut ct = [0u8; mlkem::$module::CIPHERTEXT_LEN];
                rng.fill(&mut ct);
                mlkem::$ty::decapsulate(&dk, &ct, &mut secret)
                    .expect("decapsulation must never fail on a ciphertext");
            }

            let mut bad_ek = ek;
            bad_ek[0] = 0xff;
            bad_ek[1] = 0xff;
            let mut ct = [0u8; mlkem::$module::CIPHERTEXT_LEN];
            assert!(
                mlkem::$ty::encapsulate(&mut drbg, &bad_ek, &mut ct, &mut secret).is_err(),
                "a non-canonical encapsulation key was accepted"
            );
        }
    };
}

decapsulation_survives!(
    ml_kem_512_decapsulation_survives_hostile_ciphertexts,
    kem512,
    MlKem512,
    0x8512
);
decapsulation_survives!(
    ml_kem_1024_decapsulation_survives_hostile_ciphertexts,
    kem1024,
    MlKem1024,
    0x8124
);

/// HPKE, from both ends of the wire.
///
/// Total: a hostile encapsulated key or peer public key, in every length and
/// shape, gives a context or an error and never a panic, for every AEAD.
/// Deep: random 32-byte encapsulations are X25519 points, so most of them run
/// the whole key schedule; the count proves the parser is not refusing
/// everything on its face. Sound: no random ciphertext opens, no single-bit
/// change to a genuine message, its tag or its associated data opens, and none
/// of those failures moves the receiver's sequence number, so the genuine
/// message still opens afterwards.
#[test]
fn hpke_is_total_and_sound() {
    let mut rng = Rng::new(0x4b9e);
    let mut drbg = drbg::Rng::from_entropy(&[0x5cu8; 32], b"hostile-input").unwrap();
    let recipient = hpke::KeyPair::generate(&mut drbg).unwrap();
    let aeads = [
        hpke::Aead::Aes128Gcm,
        hpke::Aead::Aes256Gcm,
        hpke::Aead::ChaCha20Poly1305,
    ];

    let mut reached = 0;
    for aead in aeads {
        for enc in hostile_inputs(&mut rng, hpke::ENC_LEN, 24) {
            if hpke::setup_receiver(&enc, &recipient, b"info", aead).is_ok() {
                reached += 1;
            }
            let _ = hpke::setup_sender(&enc, b"info", aead, &mut drbg);
        }
    }
    assert!(
        reached >= 3 * 20,
        "only {reached} hostile encapsulations reached the key schedule"
    );

    for aead in aeads {
        let (enc, mut tx) =
            hpke::setup_sender(recipient.public(), b"info", aead, &mut drbg).unwrap();
        let mut rx = hpke::setup_receiver(&enc, &recipient, b"info", aead).unwrap();

        for len in [0usize, 1, 15, 16, 17, 64] {
            for _ in 0..8 {
                let mut body = vec![0u8; len];
                rng.fill(&mut body);
                let mut tag = [0u8; hpke::TAG_LEN];
                rng.fill(&mut tag);
                assert!(
                    rx.open_in_place(b"aad", &mut body, &tag).is_err(),
                    "random {len}-byte ciphertext opened"
                );
            }
        }

        let plaintext = *b"a genuine message";
        let mut body = plaintext;
        let mut tag = [0u8; hpke::TAG_LEN];
        tx.seal_in_place(b"aad", &mut body, &mut tag).unwrap();
        for bit in 0..(body.len() + tag.len()) * 8 {
            let (mut b, mut t) = (body, tag);
            let byte = bit / 8;
            if byte < b.len() {
                b[byte] ^= 1 << (bit % 8);
            } else {
                t[byte - b.len()] ^= 1 << (bit % 8);
            }
            assert!(
                rx.open_in_place(b"aad", &mut b, &t).is_err(),
                "{aead:?}: bit {bit} flipped and opened"
            );
        }
        let mut b = body;
        assert!(
            rx.open_in_place(b"aae", &mut b, &tag).is_err(),
            "{aead:?}: other aad opened"
        );
        assert_eq!(rx.sequence(), 0, "{aead:?}: failures moved the sequence");
        let mut b = body;
        rx.open_in_place(b"aad", &mut b, &tag).unwrap();
        assert_eq!(b, plaintext);
    }
}

/// HPKE over P-384 is total on its encapsulation, the bytes an attacker sends.
///
/// Unlike X25519, almost no 97-byte string is a P-384 public key, so the
/// question is different: every hostile encapsulation, at every length, is
/// refused without a panic, and so is every single-bit change to a genuine one
/// -- each moves the point off the curve, changes its form byte, or is a
/// different valid point, which then fails to open. The genuine one still
/// opens afterwards. The context it sets up is the X25519 suite's `Context`,
/// whose soundness `hpke_is_total_and_sound` hammers.
#[test]
fn hpke_p384_is_total_on_its_encapsulation() {
    use hpke::p384;
    let mut rng = Rng::new(0x384e);
    let mut drbg = drbg::Rng::from_entropy(&[0x38u8; 32], b"hostile-input p384").unwrap();
    let recipient = p384::KeyPair::generate(&mut drbg).unwrap();
    let aead = hpke::Aead::Aes256Gcm;

    for len in [p384::ENC_LEN, 49, 96, 98, 0] {
        for enc in hostile_inputs(&mut rng, len, 24) {
            assert!(
                p384::setup_receiver(&enc, &recipient, b"info", aead).is_err(),
                "a hostile {len}-byte encapsulation was accepted"
            );
            assert!(p384::setup_sender(&enc, b"info", aead, &mut drbg).is_err());
        }
    }

    let (enc, mut tx) = p384::setup_sender(recipient.public(), b"info", aead, &mut drbg).unwrap();
    let mut body = *b"a genuine message";
    let mut tag = [0u8; hpke::TAG_LEN];
    tx.seal_in_place(b"aad", &mut body, &mut tag).unwrap();
    for bit in 0..p384::ENC_LEN * 8 {
        let mut e = enc;
        e[bit / 8] ^= 1 << (bit % 8);
        if let Ok(mut rx) = p384::setup_receiver(&e, &recipient, b"info", aead) {
            let mut b = body;
            assert!(
                rx.open_in_place(b"aad", &mut b, &tag).is_err(),
                "bit {bit} of enc flipped and the message still opened"
            );
        }
    }
    let mut rx = p384::setup_receiver(&enc, &recipient, b"info", aead).unwrap();
    rx.open_in_place(b"aad", &mut body, &tag).unwrap();
    assert_eq!(&body, b"a genuine message");
}

/// HPKE with the post-quantum KEMs (`hpke::pq`) is total on what an attacker
/// sends: hostile encapsulations of every length, and hostile public keys
/// handed to the sender, end in an error and never a panic; the single-shot
/// open answers each with the same `AuthenticationFailed`. Bits of a genuine
/// encapsulation, across both halves of the hybrids, are flipped one at a
/// time (a stride, since each costs a decapsulation): every one is refused or
/// fails to open, and the genuine message still opens. The context is the
/// crate's `Context`, whose soundness `hpke_is_total_and_sound` hammers.
#[test]
fn hpke_pq_is_total_on_its_encapsulation() {
    use hpke::pq::{self, KeyPair, PqKem, Suite};
    let mut rng = Rng::new(0x0051);
    let mut drbg = drbg::Rng::from_entropy(&[0x51u8; 32], b"hostile-input hpke-pq").unwrap();
    for suite in [
        Suite::CNSA,
        Suite::new(PqKem::MlKem1024, hpke::Kdf::Sha384, hpke::Aead::Aes256Gcm),
        Suite::new(
            PqKem::XWing,
            hpke::Kdf::Sha256,
            hpke::Aead::ChaCha20Poly1305,
        ),
        Suite::new(
            PqKem::MlKem768P256,
            hpke::Kdf::Sha256,
            hpke::Aead::Aes128Gcm,
        ),
        Suite::new(PqKem::MlKem768, hpke::Kdf::Sha256, hpke::Aead::Aes128Gcm),
        Suite::new(PqKem::MlKem512, hpke::Kdf::Sha256, hpke::Aead::Aes128Gcm),
    ] {
        let kem = suite.kem;
        let recipient = KeyPair::generate(kem, &mut drbg).unwrap();
        let mut body = *b"a genuine message";
        let mut tag = [0u8; hpke::TAG_LEN];
        let enc = pq::seal_in_place(
            suite,
            recipient.public(),
            b"info",
            b"aad",
            &mut body,
            &mut tag,
            &mut drbg,
        )
        .unwrap();
        let enc = enc.as_bytes().to_vec();

        for len in [kem.enc_len(), kem.enc_len() - 1, 97, 32, 0] {
            for e in hostile_inputs(&mut rng, len, 4) {
                let mut b = body;
                let err = pq::open_in_place(suite, &recipient, &e, b"info", b"aad", &mut b, &tag)
                    .unwrap_err();
                assert_eq!(
                    err.kind(),
                    ic_core::ErrorKind::AuthenticationFailed,
                    "{kem:?} {len}"
                );
            }
        }
        // A key of the right length may be valid: ML-KEM's modulus check
        // passes any key whose coefficients are below q, the all-zero one
        // included, and X25519's half is any 32 bytes not of small order. Each
        // must still end in a context or an error, never a panic; a wrong
        // length, and a P-384 half off the curve, are refused.
        for len in [kem.public_key_len(), kem.public_key_len() + 1, 0] {
            for pk in hostile_inputs(&mut rng, len, 2) {
                let result = pq::setup_sender(suite, &pk, b"info", &mut drbg);
                if pk.len() != kem.public_key_len()
                    || kem == PqKem::MlKem1024P384
                    || kem == PqKem::MlKem768P256
                {
                    assert!(
                        result.is_err(),
                        "{kem:?}: a hostile {}-byte public key was accepted",
                        pk.len()
                    );
                }
            }
        }
        for bit in (0..enc.len() * 8).step_by(97) {
            let mut e = enc.clone();
            e[bit / 8] ^= 1 << (bit % 8);
            let mut b = body;
            assert!(
                pq::open_in_place(suite, &recipient, &e, b"info", b"aad", &mut b, &tag).is_err(),
                "{kem:?}: bit {bit} of enc flipped and the message still opened"
            );
        }
        // The last byte, in the hybrids the curve half's.
        let mut e = enc.clone();
        *e.last_mut().unwrap() ^= 1;
        let mut b = body;
        assert!(pq::open_in_place(suite, &recipient, &e, b"info", b"aad", &mut b, &tag).is_err());

        pq::open_in_place(suite, &recipient, &enc, b"info", b"aad", &mut body, &tag).unwrap();
        assert_eq!(&body, b"a genuine message");
    }
}

/// HPKE over P-256 is total on its encapsulation, through the in-memory
/// receiver and through `setup_receiver_with`, as `hpke_p384_is_total_on_its_encapsulation`
/// is for P-384: every hostile encapsulation at every length is refused
/// without a panic, every single-bit change to a genuine one is refused or
/// fails to open, and the genuine one still opens.
#[test]
fn hpke_p256_is_total_on_its_encapsulation() {
    use hpke::p256;
    let mut rng = Rng::new(0x256e);
    let mut drbg = drbg::Rng::from_entropy(&[0x25u8; 32], b"hostile-input p256").unwrap();
    let recipient = p256::KeyPair::generate(&mut drbg).unwrap();
    let external: &dyn hpke::DhPrivate = &recipient;
    let aead = hpke::Aead::Aes128Gcm;

    for len in [p256::ENC_LEN, 33, 64, 66, 97, 0] {
        for enc in hostile_inputs(&mut rng, len, 24) {
            assert!(
                p256::setup_receiver(&enc, &recipient, b"info", aead).is_err(),
                "a hostile {len}-byte encapsulation was accepted"
            );
            assert!(hpke::setup_receiver_with(&enc, external, b"info", aead).is_err());
            assert!(p256::setup_sender(&enc, b"info", aead, &mut drbg).is_err());
        }
    }

    let (enc, mut tx) = p256::setup_sender(recipient.public(), b"info", aead, &mut drbg).unwrap();
    let mut body = *b"a genuine message";
    let mut tag = [0u8; hpke::TAG_LEN];
    tx.seal_in_place(b"aad", &mut body, &mut tag).unwrap();
    for bit in 0..p256::ENC_LEN * 8 {
        let mut e = enc;
        e[bit / 8] ^= 1 << (bit % 8);
        if let Ok(mut rx) = hpke::setup_receiver_with(&e, external, b"info", aead) {
            let mut b = body;
            assert!(
                rx.open_in_place(b"aad", &mut b, &tag).is_err(),
                "bit {bit} of enc flipped and the message still opened"
            );
        }
    }
    let mut rx = p256::setup_receiver(&enc, &recipient, b"info", aead).unwrap();
    rx.open_in_place(b"aad", &mut body, &tag).unwrap();
    assert_eq!(&body, b"a genuine message");
}

/// X-Wing is total on the bytes an attacker sends: the ciphertext and the
/// encapsulation key.
///
/// A random ciphertext decapsulates to a secret, never an error and never a
/// panic: its ML-KEM half is implicitly rejected, and a random X25519 half is
/// a point of large order with overwhelming probability. An all-zero X25519
/// half, of small order, is the one ciphertext refused. A random
/// encapsulation key is refused by ML-KEM's modulus check or encapsulated to;
/// either way nothing panics.
#[test]
fn xwing_is_total_on_hostile_input() {
    use hpke::xwing;
    let mut rng = Rng::new(0x7857);
    let mut drbg = drbg::Rng::from_entropy(&[0x58u8; 32], b"hostile-input x-wing").unwrap();
    let mut sk = [0u8; xwing::DECAPS_KEY_LEN];
    let mut pk = [0u8; xwing::ENCAPS_KEY_LEN];
    xwing::generate_key_pair(&mut drbg, &mut sk, &mut pk).unwrap();

    let mut secret = [0u8; xwing::SHARED_SECRET_LEN];
    for _ in 0..40 {
        let mut ct = [0u8; xwing::CIPHERTEXT_LEN];
        rng.fill(&mut ct);
        xwing::decapsulate(&sk, &ct, &mut secret)
            .expect("a random ciphertext must decapsulate to a secret");
    }

    let mut ct = [0u8; xwing::CIPHERTEXT_LEN];
    rng.fill(&mut ct);
    for b in &mut ct[xwing::CIPHERTEXT_LEN - 32..] {
        *b = 0;
    }
    assert!(xwing::decapsulate(&sk, &ct, &mut secret).is_err());

    for _ in 0..40 {
        let mut hostile = [0u8; xwing::ENCAPS_KEY_LEN];
        rng.fill(&mut hostile);
        let mut ct = [0u8; xwing::CIPHERTEXT_LEN];
        let _ = xwing::encapsulate(&mut drbg, &hostile, &mut ct, &mut secret);
    }

    // A genuine key still works afterwards, both ways.
    let mut sent = [0u8; 32];
    xwing::encapsulate(&mut drbg, &pk, &mut ct, &mut sent).unwrap();
    xwing::decapsulate(&sk, &ct, &mut secret).unwrap();
    assert_eq!(sent, secret);
}

/// FrodoKEM-1344, both variants, is total on the bytes an attacker sends:
/// any ciphertext decapsulates to a secret (implicit rejection, never an
/// error), any 21,520 bytes are a public key to encapsulate to, and a
/// genuine pair still agrees afterwards. Few rounds, because each operation
/// multiplies by a 1344 x 1344 matrix.
#[test]
fn frodokem_1344_is_total_on_hostile_input() {
    use ironcrypto::frodokem::{
        FrodoKem1344Aes, FrodoKem1344Shake, CIPHERTEXT_LEN, PUBLIC_KEY_LEN, SECRET_KEY_LEN,
    };
    type Keygen = fn(&mut drbg::Rng, &mut [u8], &mut [u8]) -> ironcrypto::core_types::Result<()>;
    type Encaps =
        fn(&mut drbg::Rng, &[u8], &mut [u8], &mut [u8]) -> ironcrypto::core_types::Result<()>;
    type Decaps = fn(&[u8], &[u8], &mut [u8]) -> ironcrypto::core_types::Result<()>;
    let variants: [(&str, Keygen, Encaps, Decaps); 2] = [
        (
            "shake",
            FrodoKem1344Shake::keygen_slices,
            FrodoKem1344Shake::encapsulate_slices,
            FrodoKem1344Shake::decapsulate_slices,
        ),
        (
            "aes",
            FrodoKem1344Aes::keygen_slices,
            FrodoKem1344Aes::encapsulate_slices,
            FrodoKem1344Aes::decapsulate_slices,
        ),
    ];
    let mut rng = Rng::new(0xf20d);
    for (name, keygen, encaps, decaps) in variants {
        let mut drbg = drbg::Rng::from_entropy(&[0x5bu8; 32], name.as_bytes()).unwrap();
        let mut pk = vec![0u8; PUBLIC_KEY_LEN];
        let mut sk = vec![0u8; SECRET_KEY_LEN];
        keygen(&mut drbg, &mut pk, &mut sk).unwrap();
        let mut secret = [0u8; 32];
        for _ in 0..3 {
            let mut ct = vec![0u8; CIPHERTEXT_LEN];
            rng.fill(&mut ct);
            decaps(&sk, &ct, &mut secret)
                .unwrap_or_else(|e| panic!("{name}: a random ciphertext gave {e:?}"));
        }
        for _ in 0..2 {
            let mut hostile = vec![0u8; PUBLIC_KEY_LEN];
            rng.fill(&mut hostile);
            let mut ct = vec![0u8; CIPHERTEXT_LEN];
            encaps(&mut drbg, &hostile, &mut ct, &mut secret)
                .unwrap_or_else(|e| panic!("{name}: a random public key gave {e:?}"));
        }
        let mut ct = vec![0u8; CIPHERTEXT_LEN];
        let mut sent = [0u8; 32];
        encaps(&mut drbg, &pk, &mut ct, &mut sent).unwrap();
        decaps(&sk, &ct, &mut secret).unwrap();
        assert_eq!(sent, secret, "{name}");
    }
}

/// The other FrodoKEM and eFrodoKEM sets are total on hostile input in the
/// same way as FrodoKEM-1344: random ciphertexts decapsulate to a secret,
/// random public keys encapsulate, and a genuine pair still agrees.
#[cfg(not(ic_approved_only))]
#[test]
fn frodokem_other_sets_are_total_on_hostile_input() {
    let mut rng = Rng::new(0xf20e);
    macro_rules! frodo_total {
        ($id:literal, $t:ident) => {{
            use ironcrypto::frodokem::$t as T;
            let mut drbg = drbg::Rng::from_entropy(&[0x5cu8; 32], $id.as_bytes()).unwrap();
            let mut pk = vec![0u8; T::PUBLIC_KEY_LEN];
            let mut sk = vec![0u8; T::SECRET_KEY_LEN];
            T::keygen_slices(&mut drbg, &mut pk, &mut sk).unwrap();
            let mut secret = vec![0u8; T::SHARED_SECRET_LEN];
            for _ in 0..3 {
                let mut ct = vec![0u8; T::CIPHERTEXT_LEN];
                rng.fill(&mut ct);
                T::decapsulate_slices(&sk, &ct, &mut secret)
                    .unwrap_or_else(|e| panic!("{}: a random ciphertext gave {e:?}", $id));
            }
            for _ in 0..2 {
                let mut hostile = vec![0u8; T::PUBLIC_KEY_LEN];
                rng.fill(&mut hostile);
                let mut ct = vec![0u8; T::CIPHERTEXT_LEN];
                T::encapsulate_slices(&mut drbg, &hostile, &mut ct, &mut secret)
                    .unwrap_or_else(|e| panic!("{}: a random public key gave {e:?}", $id));
            }
            let mut ct = vec![0u8; T::CIPHERTEXT_LEN];
            let mut sent = vec![0u8; T::SHARED_SECRET_LEN];
            T::encapsulate_slices(&mut drbg, &pk, &mut ct, &mut sent).unwrap();
            T::decapsulate_slices(&sk, &ct, &mut secret).unwrap();
            assert_eq!(sent, secret, "{}", $id);
        }};
    }
    frodo_total!("frodokem-640-shake", FrodoKem640Shake);
    frodo_total!("frodokem-640-aes", FrodoKem640Aes);
    frodo_total!("frodokem-976-shake", FrodoKem976Shake);
    frodo_total!("frodokem-976-aes", FrodoKem976Aes);
    frodo_total!("efrodokem-640-shake", EFrodoKem640Shake);
    frodo_total!("efrodokem-640-aes", EFrodoKem640Aes);
    frodo_total!("efrodokem-976-shake", EFrodoKem976Shake);
    frodo_total!("efrodokem-976-aes", EFrodoKem976Aes);
    frodo_total!("efrodokem-1344-shake", EFrodoKem1344Shake);
    frodo_total!("efrodokem-1344-aes", EFrodoKem1344Aes);
}

/// ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384 is total on the bytes an
/// attacker sends. A ciphertext whose lattice parts are hostile decapsulates
/// to a secret, by implicit rejection in both lattice KEMs, whenever its
/// P-384 part is a genuine point; a random P-384 part is refused, with an
/// error that depends only on public bytes. A random encapsulation key is
/// refused by ML-KEM's modulus check or P-384's point validation. Nothing
/// panics. Few rounds, because FrodoKEM multiplies by a 1344 x 1344 matrix.
#[cfg(not(ic_approved_only))]
#[test]
fn mlkem1024_frodokem1344_p384_is_total_on_hostile_input() {
    use hpke::mlkem1024_frodokem1344_p384 as kem;
    let mut rng = Rng::new(0x1344);
    let mut drbg = drbg::Rng::from_entropy(&[0x5cu8; 32], b"hostile-input three-way").unwrap();
    let mut dk = vec![0u8; kem::DECAPS_KEY_LEN];
    let mut ek = vec![0u8; kem::ENCAPS_KEY_LEN];
    kem::generate_key_pair_slices(&mut drbg, &mut dk, &mut ek).unwrap();
    let mut secret = [0u8; kem::SHARED_SECRET_LEN];

    let mut good = vec![0u8; kem::CIPHERTEXT_LEN];
    let mut sent = [0u8; 32];
    kem::encapsulate_slices(&mut drbg, &ek, &mut good, &mut sent).unwrap();
    let p384 = kem::CIPHERTEXT_LEN - 97;
    for _ in 0..3 {
        let mut ct = good.clone();
        rng.fill(&mut ct[..p384]);
        kem::decapsulate_slices(&dk, &ct, &mut secret)
            .expect("hostile lattice parts must decapsulate to a secret");
        assert_ne!(secret, sent);
    }
    for _ in 0..3 {
        let mut ct = vec![0u8; kem::CIPHERTEXT_LEN];
        rng.fill(&mut ct);
        let _ = kem::decapsulate_slices(&dk, &ct, &mut secret);
    }
    let mut ct = good.clone();
    ct[p384..].fill(0);
    assert!(kem::decapsulate_slices(&dk, &ct, &mut secret).is_err());

    for _ in 0..3 {
        let mut hostile = vec![0u8; kem::ENCAPS_KEY_LEN];
        rng.fill(&mut hostile);
        let mut ct = vec![0u8; kem::CIPHERTEXT_LEN];
        assert!(kem::encapsulate_slices(&mut drbg, &hostile, &mut ct, &mut secret).is_err());
    }

    kem::decapsulate_slices(&dk, &good, &mut secret).unwrap();
    assert_eq!(sent, secret);
}

/// MLKEM1024-P384 is total on the bytes an attacker sends: the ciphertext and
/// the encapsulation key.
///
/// A random ciphertext is almost never a point on P-384, so decapsulation
/// refuses it, with an error that depends only on public bytes; one whose
/// P-384 half is a genuine point decapsulates to a secret whatever its ML-KEM
/// half holds, by implicit rejection. A random encapsulation key is refused by
/// ML-KEM's modulus check or by P-384's point validation. Nothing panics.
#[test]
fn mlkem1024_p384_is_total_on_hostile_input() {
    use hpke::mlkem1024_p384 as hk;
    let mut rng = Rng::new(0x1024);
    let mut drbg = drbg::Rng::from_entropy(&[0x59u8; 32], b"hostile-input mlkem1024-p384").unwrap();
    let mut sk = [0u8; hk::DECAPS_KEY_LEN];
    let mut ek = [0u8; hk::ENCAPS_KEY_LEN];
    hk::generate_key_pair(&mut drbg, &mut sk, &mut ek).unwrap();
    let mut secret = [0u8; hk::SHARED_SECRET_LEN];

    // A genuine ciphertext, with a hostile ML-KEM half: always a secret.
    let mut good = [0u8; hk::CIPHERTEXT_LEN];
    let mut sent = [0u8; 32];
    hk::encapsulate(&mut drbg, &ek, &mut good, &mut sent).unwrap();
    for _ in 0..20 {
        let mut ct = good;
        rng.fill(&mut ct[..hk::CIPHERTEXT_LEN - 97]);
        hk::decapsulate(&sk, &ct, &mut secret)
            .expect("a hostile ML-KEM half must decapsulate to a secret");
        assert_ne!(secret, sent);
    }

    // Fully random ciphertexts, and the all-zero P-384 half: refused, no panic.
    for _ in 0..20 {
        let mut ct = [0u8; hk::CIPHERTEXT_LEN];
        rng.fill(&mut ct);
        let _ = hk::decapsulate(&sk, &ct, &mut secret);
    }
    let mut ct = good;
    for b in &mut ct[hk::CIPHERTEXT_LEN - 97..] {
        *b = 0;
    }
    assert!(hk::decapsulate(&sk, &ct, &mut secret).is_err());

    for _ in 0..20 {
        let mut hostile = [0u8; hk::ENCAPS_KEY_LEN];
        rng.fill(&mut hostile);
        let mut ct = [0u8; hk::CIPHERTEXT_LEN];
        assert!(hk::encapsulate(&mut drbg, &hostile, &mut ct, &mut secret).is_err());
    }

    // A genuine key still works afterwards, both ways.
    hk::decapsulate(&sk, &good, &mut secret).unwrap();
    assert_eq!(sent, secret);
}

/// MLKEM768-P256 is total on the bytes an attacker sends: the ciphertext and
/// the encapsulation key.
///
/// Same contract as `mlkem1024_p384_is_total_on_hostile_input`: a ciphertext
/// whose P-256 half is a genuine point decapsulates to a secret whatever its
/// ML-KEM-768 half holds, by implicit rejection; a random ciphertext or an
/// all-zero P-256 half is refused; random encapsulation keys are refused by
/// ML-KEM's modulus check or P-256's point validation. Nothing panics.
#[test]
fn mlkem768_p256_is_total_on_hostile_input() {
    use hpke::mlkem768_p256 as hk;
    let mut rng = Rng::new(0x0768);
    let mut drbg = drbg::Rng::from_entropy(&[0x5au8; 32], b"hostile-input mlkem768-p256").unwrap();
    let mut sk = [0u8; hk::DECAPS_KEY_LEN];
    let mut ek = [0u8; hk::ENCAPS_KEY_LEN];
    hk::generate_key_pair(&mut drbg, &mut sk, &mut ek).unwrap();
    let mut secret = [0u8; hk::SHARED_SECRET_LEN];

    // A genuine ciphertext, with a hostile ML-KEM half: always a secret.
    let mut good = [0u8; hk::CIPHERTEXT_LEN];
    let mut sent = [0u8; 32];
    hk::encapsulate(&mut drbg, &ek, &mut good, &mut sent).unwrap();
    for _ in 0..20 {
        let mut ct = good;
        rng.fill(&mut ct[..hk::CIPHERTEXT_LEN - 65]);
        hk::decapsulate(&sk, &ct, &mut secret)
            .expect("a hostile ML-KEM half must decapsulate to a secret");
        assert_ne!(secret, sent);
    }

    // Fully random ciphertexts, and the all-zero P-256 half: refused, no panic.
    for _ in 0..20 {
        let mut ct = [0u8; hk::CIPHERTEXT_LEN];
        rng.fill(&mut ct);
        let _ = hk::decapsulate(&sk, &ct, &mut secret);
    }
    let mut ct = good;
    for b in &mut ct[hk::CIPHERTEXT_LEN - 65..] {
        *b = 0;
    }
    assert!(hk::decapsulate(&sk, &ct, &mut secret).is_err());

    for _ in 0..20 {
        let mut hostile = [0u8; hk::ENCAPS_KEY_LEN];
        rng.fill(&mut hostile);
        let mut ct = [0u8; hk::CIPHERTEXT_LEN];
        assert!(hk::encapsulate(&mut drbg, &hostile, &mut ct, &mut secret).is_err());
    }

    // A genuine key still works afterwards, both ways.
    hk::decapsulate(&sk, &good, &mut secret).unwrap();
    assert_eq!(sent, secret);
}

/// Composite ML-KEM is total on hostile ciphertexts, private keys and
/// public keys, at every length near each real one.
///
/// A ciphertext whose ECDH half is a genuine point decapsulates to a secret
/// whatever its ML-KEM half holds, by implicit rejection; a random one is
/// almost never a point and is refused. Random public keys fail ML-KEM's
/// modulus check or the point's validation; random private keys fail the
/// `ECPrivateKey` framing. Nothing panics, and a genuine key works after.
#[test]
fn composite_kem_is_total_on_hostile_input() {
    use hpke::composite_kem::{self as ck, CompositeKem};
    let mut rng = Rng::new(0xc0de);
    let mut drbg = drbg::Rng::from_entropy(&[0x5bu8; 32], b"hostile-input composite kem").unwrap();
    for alg in CompositeKem::ALL {
        let mut sk = vec![0u8; alg.private_key_len()];
        let mut pk = vec![0u8; alg.public_key_len()];
        ck::generate(alg, &mut drbg, &mut sk, &mut pk).unwrap();
        let mut good = vec![0u8; alg.ciphertext_len()];
        let mut sent = [0u8; 32];
        ck::encapsulate(alg, &mut drbg, &pk, &mut good, &mut sent).unwrap();
        let point = 1 + 2 * alg.scalar_len();
        let mut secret = [0u8; 32];

        for _ in 0..8 {
            let mut ct = good.clone();
            let pq = ct.len() - point;
            rng.fill(&mut ct[..pq]);
            ck::decapsulate(alg, &sk, &ct, &mut secret)
                .expect("a hostile ML-KEM half must decapsulate to a secret");
            assert_ne!(secret, sent);
        }
        for len in [
            0,
            1,
            alg.ciphertext_len() - 1,
            alg.ciphertext_len(),
            alg.ciphertext_len() + 1,
        ] {
            for bad in hostile_inputs(&mut rng, len, 4) {
                let _ = ck::decapsulate(alg, &sk, &bad, &mut secret);
            }
        }
        for len in [
            0,
            64,
            alg.private_key_len() - 1,
            alg.private_key_len(),
            alg.private_key_len() + 1,
        ] {
            for bad in hostile_inputs(&mut rng, len, 4) {
                assert!(ck::decapsulate(alg, &bad, &good, &mut secret).is_err());
                let mut out = vec![0u8; alg.public_key_len()];
                assert!(ck::public_key(alg, &bad, &mut out).is_err());
            }
        }
        for len in [
            0,
            alg.public_key_len() - 1,
            alg.public_key_len(),
            alg.public_key_len() + 1,
        ] {
            for bad in hostile_inputs(&mut rng, len, 4) {
                assert!(ck::validate_public_key(alg, &bad).is_err());
                let mut ct = vec![0u8; alg.ciphertext_len()];
                assert!(ck::encapsulate(alg, &mut drbg, &bad, &mut ct, &mut secret).is_err());
            }
        }
        ck::decapsulate(alg, &sk, &good, &mut secret).unwrap();
        assert_eq!(secret, sent, "{}", alg.name());
    }
}

/// HSS/LMS verification is total on everything it is handed.
///
/// A signature's lengths are dictated by typecodes inside it, and an HSS
/// signature carries the public keys of its lower levels, so the parser is
/// driven almost entirely by the signer's bytes. Random strings of every
/// length around the real ones, as key and as signature, are refused without
/// a panic, and so is a genuine signature with every one of its typecode and
/// length-bearing fields set to each of a set of hostile values.
#[test]
fn hss_lms_is_total_on_keys_and_signatures() {
    use ironcrypto::lms;
    let mut rng = Rng::new(0x1a5);
    let (key, message, signature) = lms::example();

    for len in [0usize, 3, 4, 8, 51, 52, 53, 60, 783, 784, 785, 1296, 5000] {
        for input in hostile_inputs(&mut rng, len, 16) {
            assert!(lms::verify(&key, &message, &input).is_err(), "as signature");
            assert!(lms::verify(&input, &message, &signature).is_err(), "as key");
            assert!(lms::verify_lms(&input, &message, &input).is_err());
            let _ = lms::parameters(&input);
        }
    }

    // The fields that steer the parser: the level count, the leaf number, the
    // LM-OTS typecode, and the LMS typecode after the one-time signature.
    let lms_type_at = 4 + 4 + 4 + 24 * 27;
    for at in [0usize, 4, 8, lms_type_at] {
        for value in [
            0u32,
            1,
            4,
            5,
            8,
            0x0a,
            0x10,
            0x14,
            0x18,
            0x19,
            0x8000_0000,
            u32::MAX,
        ] {
            let mut bad = signature;
            bad[at..at + 4].copy_from_slice(&value.to_be_bytes());
            if bad != signature {
                assert!(
                    lms::verify(&key, &message, &bad).is_err(),
                    "field at {at} set to {value:#x}"
                );
            }
        }
    }
    // A level count that promises more signed keys than there are bytes for.
    for levels in 2u8..=8 {
        let mut k = key;
        k[3] = levels;
        let mut s = signature;
        s[3] = levels - 1;
        assert!(lms::verify(&k, &message, &s).is_err(), "{levels} levels");
    }
    lms::verify(&key, &message, &signature).unwrap();
}

/// XMSS and XMSS^MT signatures are the signer's bytes and the key is the
/// caller's. Random strings of every length around the real ones, as key and
/// as signature, are refused without a panic; so is RFC 9802's genuine
/// signature with its index set to hostile values, with bits flipped across
/// it, and under every type code, XMSS and XMSS^MT, with lengths that match
/// and lengths that do not.
#[test]
fn xmss_is_total_on_keys_and_signatures() {
    use ironcrypto::xmss;
    let mut rng = Rng::new(0x3a55);
    let (key, message, signature) = xmss::example();

    for len in [
        0usize, 3, 4, 51, 52, 53, 67, 68, 69, 1491, 1492, 2499, 2500, 2501, 4963, 9000,
    ] {
        for input in hostile_inputs(&mut rng, len, 8) {
            assert!(
                xmss::verify(&key, &message, &input).is_err(),
                "as signature"
            );
            assert!(
                xmss::verify_mt(&key, &message, &input).is_err(),
                "as MT signature"
            );
            assert!(
                xmss::verify(&input, &message, &signature).is_err(),
                "as key"
            );
            assert!(
                xmss::verify_mt(&input, &message, &signature).is_err(),
                "as MT key"
            );
            let _ = xmss::parameters(&input);
            let _ = xmss::parameters_mt(&input);
        }
    }

    // The index: every value that steers the tree and layer arithmetic.
    for value in [
        1u32,
        2,
        511,
        512,
        1023,
        1024,
        1 << 20,
        0x8000_0000,
        u32::MAX,
    ] {
        let mut bad = signature;
        bad[..4].copy_from_slice(&value.to_be_bytes());
        assert!(
            xmss::verify(&key, &message, &bad).is_err(),
            "index {value:#x}"
        );
    }

    // A bit flipped at positions across the signature, and across the key.
    for at in (0..signature.len()).step_by(97) {
        let mut bad = signature;
        bad[at] ^= 0x80;
        assert!(
            xmss::verify(&key, &message, &bad).is_err(),
            "signature bit {at}"
        );
    }
    for at in 0..key.len() {
        let mut bad = key;
        bad[at] ^= 0x01;
        assert!(
            xmss::verify(&bad, &message, &signature).is_err(),
            "key bit {at}"
        );
    }

    // Every type code, as XMSS and as XMSS^MT, on the real key and signature
    // and on a key of the length that code dictates: whatever the code, it
    // either names a set of another length, is refused as unsupported, or
    // computes and fails. A signature of each set's own length, all zero,
    // drives the full computation for every approved set without a panic.
    for code in (0u32..=0x40).chain([0x100, 0x8000_0000, u32::MAX]) {
        for multi in [false, true] {
            let verify = if multi { xmss::verify_mt } else { xmss::verify };
            let parameters = if multi {
                xmss::parameters_mt
            } else {
                xmss::parameters
            };
            let mut k = key;
            k[..4].copy_from_slice(&code.to_be_bytes());
            assert!(verify(&k, &message, &signature).is_err() || (code == 1 && !multi));
            for n in [24usize, 32, 64] {
                let mut k = vec![0x5au8; 4 + 2 * n];
                k[..4].copy_from_slice(&code.to_be_bytes());
                if let Ok(p) = parameters(&k) {
                    assert_eq!(p.hash.output_len(), n);
                    let zero = vec![0u8; p.signature_len()];
                    assert!(verify(&k, &message, &zero).is_err(), "{code:#x}");
                } else {
                    assert!(verify(&k, &message, &signature).is_err(), "{code:#x}");
                }
            }
        }
    }
    xmss::verify(&key, &message, &signature).unwrap();
}

/// SLH-DSA verification is total on keys and signatures.
///
/// A signature has no internal lengths or typecodes: every field is at a
/// fixed offset for its parameter set. So what an attacker controls is the
/// length, which must be exact, and the bytes, which only have to fail. For
/// each fast-signing set of both hash families: hostile strings of the right
/// length and of lengths around it, as signature and as public key, are
/// refused without a panic; so is a genuine signature under every other
/// parameter set, including the one of the same size and the other hash.
#[test]
fn slh_dsa_is_total_on_keys_and_signatures() {
    use ironcrypto::slhdsa::{self, ParameterSet};
    let mut rng = Rng::new(0x51d5a);
    for set in [ParameterSet::Sha2_128f, ParameterSet::Shake_128f] {
        let seed = [0x5du8; 16];
        let mut sk = [0u8; 64];
        let mut pk = [0u8; 32];
        slhdsa::keygen_internal(set, &seed, &seed, &seed, &mut sk, &mut pk).unwrap();
        let mut signature = vec![0u8; set.signature_len()];
        slhdsa::sign_deterministic(set, &sk, b"message", b"", &mut signature).unwrap();
        slhdsa::verify(set, &pk, b"message", b"", &signature).unwrap();

        let len = set.signature_len();
        for l in [0, 1, len - 1, len, len + 1, 7856] {
            for input in hostile_inputs(&mut rng, l, 4) {
                assert!(slhdsa::verify(set, &pk, b"message", b"", &input).is_err());
            }
        }
        for l in [0usize, 16, 31, 32, 33, 48, 64] {
            for input in hostile_inputs(&mut rng, l, 4) {
                assert!(slhdsa::verify(set, &input, b"message", b"", &signature).is_err());
            }
        }
        for other in ParameterSet::ALL.iter().filter(|s| **s != set) {
            assert!(
                slhdsa::verify(*other, &pk, b"message", b"", &signature).is_err(),
                "a {} signature verified as {}",
                set.id(),
                other.id()
            );
        }
        // And signing is total on its inputs: wrong-length keys, buffers and
        // randomness are refused, not indexed.
        let mut out = vec![0u8; len];
        for l in [0usize, 63, 65, 128] {
            let key = vec![1u8; l];
            assert!(slhdsa::sign_deterministic(set, &key, b"m", b"", &mut out).is_err());
        }
        assert!(slhdsa::sign_deterministic(set, &sk, b"m", b"", &mut out[..len - 1]).is_err());
    }
}

/// `chacha20-poly1305@openssh.com` opens packets straight off the network,
/// and reads their length before anything is authenticated. Whatever arrives,
/// `decrypt_length` and `open` return rather than panic; nothing forged
/// opens; a packet that fails its tag is cleared, and one too short to hold
/// a length is refused untouched.
#[test]
fn openssh_chacha20_poly1305_is_total_and_sound() {
    use ironcrypto::cipher::openssh::ChaCha20Poly1305;
    let mut rng = Rng::new(0x55e1);
    let key: Vec<u8> = (0..64).map(|_| rng.byte()).collect();
    let c = ChaCha20Poly1305::new(&key).unwrap();

    // Any four bytes decrypt to some length; the call is total.
    for _ in 0..1000 {
        let enc = [rng.byte(), rng.byte(), rng.byte(), rng.byte()];
        c.decrypt_length(rng.byte() as u32, enc).unwrap();
    }
    // Random packets and tags of every short length, and some long ones.
    for _ in 0..500 {
        let n = rng.below(600);
        let mut p: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        let tag: [u8; 16] = core::array::from_fn(|_| rng.byte());
        let before = p.clone();
        let err = c.open(rng.byte() as u32, &mut p, &tag).unwrap_err();
        if n < 4 {
            // No length field: refused before any tag check or decryption.
            assert_eq!(err.kind(), ic_core::ErrorKind::InvalidLength, "{n}");
            assert_eq!(p, before, "a short packet was changed");
        } else {
            assert_eq!(err.kind(), ic_core::ErrorKind::AuthenticationFailed, "{n}");
            assert!(
                p.iter().all(|&b| b == 0),
                "a refused packet was left in place"
            );
        }
    }
    // Mutations of a valid packet: every byte, the tag, the sequence number.
    let plain: Vec<u8> = (0..100).map(|_| rng.byte()).collect();
    let mut sealed = plain.clone();
    let mut tag = [0u8; 16];
    c.seal(9, &mut sealed, &mut tag).unwrap();
    for i in 0..sealed.len() {
        let mut p = sealed.clone();
        p[i] ^= 1 << (rng.byte() % 8);
        assert!(c.open(9, &mut p, &tag).is_err(), "byte {i}");
    }
    for i in 0..16 {
        let mut t = tag;
        t[i] ^= 1;
        assert!(c.open(9, &mut sealed.clone(), &t).is_err(), "tag byte {i}");
    }
    assert!(c.open(10, &mut sealed.clone(), &tag).is_err());
    // Truncated packets: shorter than the length field is a length error,
    // anything else fails the tag.
    for n in 0..sealed.len() {
        assert!(c.open(9, &mut sealed[..n].to_vec(), &tag).is_err(), "{n}");
    }
    // Degenerate tags.
    for t in [[0u8; 16], [0xff; 16]] {
        assert!(c.open(9, &mut sealed.clone(), &t).is_err());
    }
    // And the real one still opens.
    let mut p = sealed.clone();
    c.open(9, &mut p, &tag).unwrap();
    assert_eq!(p, plain);
}
