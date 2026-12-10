//! `verify_streamed` and `verify_spki_streamed` allocate nothing, for every
//! kind of key, in a build with `std`.
//!
//! ISL's TLS engine promises no heap allocation during a handshake, and a
//! handshake verifies a certificate chain: whatever key a certificate carries
//! goes through here. Each case below is a key of one kind, a valid
//! signature and the same signature with one byte changed; each is verified
//! with this thread's allocations counted, and the count must be zero.
//!
//! The count is per thread, because the test harness runs tests on several
//! threads at once and their setup allocates. The keys and signatures are
//! made, and the signers run, before counting starts, so a table a family
//! builds on first use (Ed25519's basepoint table, in `OnceLock` statics with
//! no heap behind them) is already built when it is counted; a family that
//! allocated only on first use would not be seen here.
//!
//! The counter is checked twice: it counts an allocation made on purpose,
//! and with `std` it sees the default `verify` allocate for ML-DSA, which
//! holds its matrix on the heap. Without those checks a counter that counted
//! nothing would pass every assertion here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use ic_core::sig::SignatureAlgorithm;
use ic_core::traits::SignatureScheme;
use ic_core::ErrorKind;
use ic_pkix::der::Writer;
use ic_pkix::{oid, KeyAlgorithm, PublicKeyInfo};
#[cfg(feature = "std")]
use ic_sig::verify;
use ic_sig::{verify_spki_streamed, verify_streamed, PublicKey};

struct Counting;

std::thread_local! {
    // `const` and `Copy`: no lazy initialisation and no destructor, so
    // touching these from inside the allocator cannot itself allocate.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

fn note() {
    let _ = ARMED.try_with(|armed| {
        if armed.get() {
            let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        }
    });
}

// SAFETY: every call is forwarded to `System` unchanged; the bookkeeping
// touches only two thread-local cells.
unsafe impl GlobalAlloc for Counting {
    /// # Safety
    ///
    /// As `GlobalAlloc::alloc` requires: `layout` has non-zero size. The
    /// call is forwarded to `System` unchanged.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note();
        // SAFETY: as the caller guarantees for `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }
    /// # Safety
    ///
    /// As `GlobalAlloc::alloc_zeroed` requires: `layout` has non-zero size.
    /// The call is forwarded to `System` unchanged.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note();
        // SAFETY: as the caller guarantees for `GlobalAlloc::alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }
    /// # Safety
    ///
    /// As `GlobalAlloc::realloc` requires: `ptr` came from this allocator
    /// with `layout`, and `new_size` is non-zero and does not overflow when
    /// rounded to `layout`'s alignment. The call is forwarded to `System`
    /// unchanged.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note();
        // SAFETY: as the caller guarantees for `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    /// # Safety
    ///
    /// As `GlobalAlloc::dealloc` requires: `ptr` came from this allocator
    /// with `layout`. The call is forwarded to `System` unchanged.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as the caller guarantees for `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// `f`'s result, and how many allocations this thread made while it ran.
fn allocations<R>(f: impl FnOnce() -> R) -> (R, usize) {
    COUNT.with(|c| c.set(0));
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (out, COUNT.with(|c| c.get()))
}

/// One key, as a certificate would carry it, and a signature it made.
struct Case {
    algorithm: SignatureAlgorithm,
    spki: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

const MESSAGE: &[u8] = b"a tbsCertificate, or a handshake transcript";

/// A seeded generator: the same keys every run.
fn rng() -> ic_drbg::Rng {
    ic_drbg::Rng::from_entropy(&[0x5c; 48], b"ic-sig no_alloc").unwrap()
}

/// A `SubjectPublicKeyInfo` with no parameters, as RFC 9881, 9909, 9708 and
/// 10073 write theirs.
fn spki_without_parameters(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; key.len() + 64];
    let mut w = Writer::new(&mut buf);
    w.push_bit_string(key).unwrap();
    let start = w.len();
    w.push_oid(algorithm).unwrap();
    w.push_wrapper(ic_pkix::der::SEQUENCE, start).unwrap();
    w.push_wrapper(ic_pkix::der::SEQUENCE, 0).unwrap();
    let n = w.finish();
    buf.truncate(n);
    buf
}

fn spki_of(info: PublicKeyInfo<'_>) -> Vec<u8> {
    let mut buf = vec![0u8; 1200];
    let n = info.to_der(&mut buf).unwrap();
    buf.truncate(n);
    buf
}

/// ECDSA on each curve: a DER `Ecdsa-Sig-Value`, as X.509 carries it.
fn ecdsa_cases(cases: &mut Vec<Case>) {
    macro_rules! curve {
        ($scheme:ty, $key:ident, $alg:ident, $d:expr, $point:literal, $fixed:literal) => {{
            let d = $d;
            let mut point = [0u8; $point];
            <$scheme as SignatureScheme>::public_key(&d, &mut point).unwrap();
            let mut fixed = [0u8; $fixed];
            <$scheme as SignatureScheme>::sign(&d, MESSAGE, &mut fixed).unwrap();
            let mut der = vec![0u8; $fixed + 16];
            let n = ic_pkix::ecdsa_signature::to_der(&fixed, &mut der).unwrap();
            der.truncate(n);
            cases.push(Case {
                algorithm: SignatureAlgorithm::$alg,
                spki: spki_of(PublicKeyInfo::Ec {
                    algorithm: KeyAlgorithm::$key,
                    point: &point,
                }),
                message: MESSAGE.to_vec(),
                signature: der,
            });
        }};
    }
    curve!(
        ic_ec::p256::EcdsaP256Sha256,
        EcP256,
        EcdsaP256Sha256,
        [0x11u8; 32],
        65,
        64
    );
    curve!(
        ic_ec::p384::EcdsaP384Sha384,
        EcP384,
        EcdsaP384Sha384,
        [0x22u8; 48],
        97,
        96
    );
    // P-521's scalar is 66 bytes, whose top byte holds one bit.
    let mut d = [0x33u8; 66];
    d[0] = 0x01;
    curve!(
        ic_ec::p521::EcdsaP521Sha512,
        EcP521,
        EcdsaP521Sha512,
        d,
        133,
        132
    );
}

/// Ed25519 and Ed448, which an approved-only build leaves out.
#[cfg(not(ic_approved_only))]
fn eddsa_cases(cases: &mut Vec<Case>) {
    let seed = [0x44u8; 32];
    let mut pk = [0u8; 32];
    ic_ec::Ed25519::public_key(&seed, &mut pk).unwrap();
    let mut sig = vec![0u8; 64];
    ic_ec::Ed25519::sign(&seed, MESSAGE, &mut sig).unwrap();
    cases.push(Case {
        algorithm: SignatureAlgorithm::Ed25519,
        spki: spki_of(PublicKeyInfo::Ed25519(&pk)),
        message: MESSAGE.to_vec(),
        signature: sig,
    });

    let seed = [0x55u8; 57];
    let mut pk = [0u8; 57];
    ic_ec::Ed448::public_key(&seed, &mut pk).unwrap();
    let mut sig = vec![0u8; 114];
    ic_ec::Ed448::sign(&seed, MESSAGE, &mut sig).unwrap();
    cases.push(Case {
        algorithm: SignatureAlgorithm::Ed448,
        spki: spki_of(PublicKeyInfo::Ed448(&pk)),
        message: MESSAGE.to_vec(),
        signature: sig,
    });
}

#[cfg(ic_approved_only)]
fn eddsa_cases(_cases: &mut Vec<Case>) {}

/// All six RSA algorithms, PKCS#1 v1.5 and PSS, under one 2048-bit key.
fn rsa_cases(cases: &mut Vec<Case>) {
    let key = Box::new(ic_rsa::generate(2048, &mut rng()).unwrap());
    let public = key.public_key();
    let mut modulus = vec![0u8; public.size()];
    public.modulus_bytes(&mut modulus).unwrap();
    let spki = spki_of(PublicKeyInfo::Rsa {
        modulus: &modulus,
        exponent: public.exponent(),
    });
    use SignatureAlgorithm as A;
    for algorithm in [
        A::RsaPkcs1Sha256,
        A::RsaPkcs1Sha384,
        A::RsaPkcs1Sha512,
        A::RsaPssSha256,
        A::RsaPssSha384,
        A::RsaPssSha512,
    ] {
        let mut sig = vec![0u8; public.size()];
        let r = &mut rng();
        match algorithm {
            A::RsaPkcs1Sha256 => ic_rsa::Pkcs1Sha256::sign(&key, MESSAGE, &mut sig),
            A::RsaPkcs1Sha384 => ic_rsa::Pkcs1Sha384::sign(&key, MESSAGE, &mut sig),
            A::RsaPkcs1Sha512 => ic_rsa::Pkcs1Sha512::sign(&key, MESSAGE, &mut sig),
            A::RsaPssSha256 => ic_rsa::PssSha256::sign(&key, MESSAGE, r, &mut sig),
            A::RsaPssSha384 => ic_rsa::PssSha384::sign(&key, MESSAGE, r, &mut sig),
            _ => ic_rsa::PssSha512::sign(&key, MESSAGE, r, &mut sig),
        }
        .unwrap();
        cases.push(Case {
            algorithm,
            spki: spki.clone(),
            message: MESSAGE.to_vec(),
            signature: sig,
        });
    }
}

/// ML-DSA at each parameter set: pure, with the empty context, as RFC 9881
/// signs a certificate.
fn ml_dsa_cases(cases: &mut Vec<Case>) {
    macro_rules! set {
        ($set:ident, $alg:ident, $oid:ident) => {{
            use ic_mldsa::$set as m;
            let mut pk = vec![0u8; m::PUBLIC_KEY_LEN];
            let mut sk = Box::new([0u8; m::SECRET_KEY_LEN]);
            let pk_arr: &mut [u8; m::PUBLIC_KEY_LEN] = (&mut pk[..]).try_into().unwrap();
            assert!(m::keygen(&[0x66; 32], pk_arr, &mut sk));
            let mut sig = Box::new([0u8; m::SIGNATURE_LEN]);
            assert!(m::sign(&sk, MESSAGE, b"", &[0x77; 32], &mut sig));
            cases.push(Case {
                algorithm: SignatureAlgorithm::$alg,
                spki: spki_without_parameters(oid::$oid, &pk),
                message: MESSAGE.to_vec(),
                signature: sig.to_vec(),
            });
        }};
    }
    set!(sign44, MlDsa44, ML_DSA_44);
    set!(sign, MlDsa65, ML_DSA_65);
    set!(sign87, MlDsa87, ML_DSA_87);
}

/// Every composite: ML-DSA with Ed25519, Ed448 and ECDSA P-384.
#[cfg(not(ic_approved_only))]
fn composite_cases(cases: &mut Vec<Case>) {
    use ic_sig::composite::{self, Composite};
    for c in Composite::ALL {
        let mut sk = vec![0u8; c.private_key_len()];
        let mut pk = vec![0u8; c.public_key_len()];
        composite::generate(c, &mut rng(), &mut sk, &mut pk).unwrap();
        let mut sig = vec![0u8; c.signature_len()];
        let n = composite::sign(c, &sk, MESSAGE, b"", &mut rng(), &mut sig).unwrap();
        sig.truncate(n);
        cases.push(Case {
            algorithm: SignatureAlgorithm::from_id(c.id()).unwrap(),
            spki: spki_without_parameters(c.oid(), &pk),
            message: MESSAGE.to_vec(),
            signature: sig,
        });
    }
}

#[cfg(ic_approved_only)]
fn composite_cases(_cases: &mut Vec<Case>) {}

/// HSS/LMS, RFC 9858's A.1 case.
fn hss_lms_cases(cases: &mut Vec<Case>) {
    let (pk, message, signature) = ic_lms::example();
    cases.push(Case {
        algorithm: SignatureAlgorithm::HssLms,
        spki: spki_without_parameters(oid::HSS_LMS, &pk),
        message: message.to_vec(),
        signature: signature.to_vec(),
    });
}

/// SLH-DSA, a SHA-2 set and a SHAKE set. Every set verifies through the same
/// code with its own constants; the two hash families are the two paths.
fn slh_dsa_cases(cases: &mut Vec<Case>) {
    use ic_slhdsa::ParameterSet as P;
    for (set, id) in [
        (P::Sha2_128f, oid::SLH_DSA_SHA2_128F),
        (P::Shake_256f, oid::SLH_DSA_SHAKE_256F),
    ] {
        let n = set.n();
        let seed = [0x88u8; 32];
        let (mut sk, mut pk) = ([0u8; 128], [0u8; 64]);
        let (sk, pk) = (&mut sk[..4 * n], &mut pk[..2 * n]);
        ic_slhdsa::keygen_internal(set, &seed[..n], &seed[..n], &seed[..n], sk, pk).unwrap();
        let mut sig = vec![0u8; set.signature_len()];
        ic_slhdsa::sign_deterministic(set, sk, MESSAGE, b"", &mut sig).unwrap();
        cases.push(Case {
            algorithm: SignatureAlgorithm::from_id(set.id()).unwrap(),
            spki: spki_without_parameters(id, pk),
            message: MESSAGE.to_vec(),
            signature: sig,
        });
    }
}

fn all_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    ecdsa_cases(&mut cases);
    eddsa_cases(&mut cases);
    rsa_cases(&mut cases);
    ml_dsa_cases(&mut cases);
    composite_cases(&mut cases);
    hss_lms_cases(&mut cases);
    slh_dsa_cases(&mut cases);
    cases
}

/// The kinds of key the cases cover. `PublicKey` is `non_exhaustive`, so a
/// new variant does not fail to compile here; it is listed when it is added.
fn expected_kinds() -> Vec<&'static str> {
    let mut kinds = vec!["ecdsa-p256", "ecdsa-p384", "ecdsa-p521"];
    if !cfg!(ic_approved_only) {
        kinds.extend(["ed25519", "ed448"]);
    }
    kinds.extend(["rsa", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]);
    if !cfg!(ic_approved_only) {
        kinds.extend([
            "mldsa44-ed25519-sha512",
            "mldsa65-ed25519-sha512",
            "mldsa87-ed448-shake256",
            "mldsa87-ecdsa-p384-sha512",
        ]);
    }
    kinds.extend(["hss-lms", "slh-dsa-sha2-128f", "slh-dsa-shake-256f"]);
    kinds
}

/// The signature with one byte in its middle changed.
fn damaged(signature: &[u8]) -> Vec<u8> {
    let mut bad = signature.to_vec();
    bad[signature.len() / 2] ^= 0x01;
    bad
}

#[test]
fn the_counter_counts() {
    let (v, n) = allocations(|| std::hint::black_box(Vec::<u8>::with_capacity(1)));
    drop(v);
    assert_eq!(n, 1);
}

/// Every kind of key, a valid signature and a refused one, through both
/// streamed entry points: no allocation, and the verdict expected.
#[test]
fn streamed_verification_allocates_nothing_for_any_key() {
    let cases = all_cases();
    let mut kinds = Vec::new();
    for case in &cases {
        let key = PublicKey::from_spki(&case.spki).unwrap();
        let id = case.algorithm.id();
        if !kinds.contains(&key.kind_id()) {
            kinds.push(key.kind_id());
        }
        let bad = damaged(&case.signature);
        for (signature, valid) in [(&case.signature, true), (&bad, false)] {
            let (r, n) =
                allocations(|| verify_streamed(case.algorithm, &key, &case.message, signature));
            assert_eq!(r.is_ok(), valid, "{id}: verify_streamed {r:?}");
            if !valid {
                assert_eq!(
                    r.unwrap_err().kind(),
                    ErrorKind::AuthenticationFailed,
                    "{id}"
                );
            }
            assert_eq!(n, 0, "{id}: verify_streamed, valid {valid}");

            let (r, n) = allocations(|| {
                verify_spki_streamed(case.algorithm, &case.spki, &case.message, signature)
            });
            assert_eq!(r.is_ok(), valid, "{id}: verify_spki_streamed {r:?}");
            assert_eq!(n, 0, "{id}: verify_spki_streamed, valid {valid}");
        }
    }
    assert_eq!(
        kinds,
        expected_kinds(),
        "the cases did not cover every kind of key"
    );
}

/// With `std`, the default `verify` allocates for ML-DSA, alone or in a
/// composite, and for nothing else: `A` held on the heap, and where the CPU
/// runs four or eight SHAKE streams as one, the list of streams to run, so
/// one or two allocations a call. This is the reason `verify_streamed`
/// exists, and it shows the counter sees the allocations the test above
/// says are absent.
#[cfg(feature = "std")]
#[test]
fn the_default_verify_allocates_only_for_ml_dsa() {
    for case in &all_cases() {
        let key = PublicKey::from_spki(&case.spki).unwrap();
        let holds_a = key.kind_id().starts_with("ml-dsa") || key.kind_id().starts_with("mldsa");
        let bad = damaged(&case.signature);
        for (signature, valid) in [(&case.signature, true), (&bad, false)] {
            let (r, n) = allocations(|| verify(case.algorithm, &key, &case.message, signature));
            let id = case.algorithm.id();
            assert_eq!(r.is_ok(), valid, "{id}");
            if holds_a {
                assert!(
                    (1..=2).contains(&n),
                    "{id}: default verify, valid {valid}: {n}"
                );
            } else {
                assert_eq!(n, 0, "{id}: default verify, valid {valid}");
            }
        }
    }
}
