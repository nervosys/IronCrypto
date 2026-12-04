//! The C entry points, called as C would call them: raw pointers and
//! lengths.
//!
//! - every function round-trips, and what it makes verifies under the
//!   ordinary `ic_mldsa`, `ic_ec` and `ic_sig` APIs, and the reverse;
//! - every pointer of every function is refused when null, and every fixed
//!   length when off by one either way or zero, with outputs left zeroed;
//! - overlapping buffers, unknown flags and overlong contexts are refused;
//! - P-384 signatures are low-`s`, and a scalar is accepted exactly when it
//!   lies in `[1, n-1]`.

use core::ptr::{null, null_mut};
use ic_core::traits::SignatureScheme;
use ic_ec::p384::EcdsaP384Sha384;
use ic_mldsa::sign87;
use ironcrypto_ffi::*;

// -- A harness for every pointer and every length --------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// A required input.
    In,
    /// A message or context: null allowed when empty.
    Opt,
    /// An output.
    Out,
}

#[derive(Clone, Debug)]
struct Arg {
    name: &'static str,
    kind: Kind,
    bytes: Vec<u8>,
    null: bool,
    /// Lengths that must be refused with IC_ERR_LENGTH.
    bad: Vec<usize>,
}

impl Arg {
    fn new(name: &'static str, kind: Kind, bytes: Vec<u8>) -> Self {
        let n = bytes.len();
        let bad = match kind {
            Kind::Opt => Vec::new(),
            _ => vec![n - 1, n + 1, 0],
        };
        Self {
            name,
            kind,
            bytes,
            null: false,
            bad,
        }
    }

    fn bad(mut self, bad: &[usize]) -> Self {
        self.bad = bad.to_vec();
        self
    }

    fn p(&self) -> *const u8 {
        if self.null {
            null()
        } else {
            self.bytes.as_ptr()
        }
    }

    fn m(&mut self) -> *mut u8 {
        if self.null {
            null_mut()
        } else {
            self.bytes.as_mut_ptr()
        }
    }

    fn n(&self) -> usize {
        self.bytes.len()
    }
}

/// One function: its arguments, valid, and a call over them.
struct Case {
    name: &'static str,
    args: Vec<Arg>,
    call: fn(&mut [Arg]) -> i32,
}

const FILL: u8 = 0xa5;

fn run(case: &Case, args: &mut [Arg]) -> i32 {
    for a in args.iter_mut().filter(|a| a.kind == Kind::Out) {
        a.bytes.fill(FILL);
    }
    (case.call)(args)
}

fn seed() -> Vec<u8> {
    vec![0x11; 32]
}

/// RFC 6979 A.2.6's P-384 private key: a scalar known to be in range.
fn scalar() -> Vec<u8> {
    unhex("6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5")
}

fn unhex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).unwrap();
    out
}

fn mldsa_pk() -> Vec<u8> {
    let mut pk = vec![0u8; IC_MLDSA87_PUBLIC_KEY_LEN];
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe { ic_mldsa87_public_key(seed().as_ptr(), 32, pk.as_mut_ptr(), pk.len()) };
    assert_eq!(code, IC_OK);
    pk
}

fn mldsa_sk() -> Vec<u8> {
    let (mut pk, mut sk) = (
        [0u8; IC_MLDSA87_PUBLIC_KEY_LEN],
        vec![0u8; IC_MLDSA87_SECRET_KEY_LEN],
    );
    assert!(sign87::keygen(
        &[0x11; 32],
        &mut pk,
        (&mut sk[..]).try_into().unwrap()
    ));
    sk
}

fn p384_pk() -> Vec<u8> {
    let mut pk = vec![0u8; 97];
    EcdsaP384Sha384::public_key(&scalar(), &mut pk).unwrap();
    pk
}

const MSG: &[u8] = b"0123456789abcdef\x01";
const CTX: &[u8] = b"";

fn mldsa_sig() -> Vec<u8> {
    let mut sig = vec![0u8; IC_MLDSA87_SIGNATURE_LEN];
    let sk = mldsa_sk();
    assert!(sign87::sign_deterministic(
        (&sk[..]).try_into().unwrap(),
        MSG,
        CTX,
        (&mut sig[..]).try_into().unwrap()
    ));
    sig
}

fn p384_sig() -> Vec<u8> {
    let mut sig = vec![0u8; 96];
    EcdsaP384Sha384::sign(&scalar(), MSG, &mut sig).unwrap();
    sig
}

#[cfg(not(ic_approved_only))]
fn composite_keys() -> (Vec<u8>, Vec<u8>) {
    let (mut sk, mut pk) = (
        vec![0u8; IC_COMPOSITE_PRIVATE_KEY_LEN],
        vec![0u8; IC_COMPOSITE_PUBLIC_KEY_LEN],
    );
    // SAFETY: valid buffers of the stated lengths.
    let code =
        unsafe { ic_composite_generate(sk.as_mut_ptr(), sk.len(), pk.as_mut_ptr(), pk.len()) };
    assert_eq!(code, IC_OK);
    (sk, pk)
}

fn cases() -> Vec<Case> {
    use Kind::*;
    let mut v = vec![
        Case {
            name: "ic_random_seed",
            args: vec![Arg::new("out", Out, vec![0; 32])],
            // SAFETY: every pointer is valid for its length.
            call: |a| unsafe { ic_random_seed(a[0].m(), a[0].n()) },
        },
        Case {
            name: "ic_mldsa87_keypair",
            args: vec![
                Arg::new("seed", In, seed()),
                Arg::new("pk", Out, vec![0; IC_MLDSA87_PUBLIC_KEY_LEN]),
                Arg::new("sk", Out, vec![0; IC_MLDSA87_SECRET_KEY_LEN]),
            ],
            call: |a| {
                let (s, o) = a.split_at_mut(1);
                let (pk, sk) = o.split_at_mut(1);
                // SAFETY: every pointer is valid for its length.
                unsafe {
                    ic_mldsa87_keypair(
                        s[0].p(),
                        s[0].n(),
                        pk[0].m(),
                        pk[0].n(),
                        sk[0].m(),
                        sk[0].n(),
                    )
                }
            },
        },
        Case {
            name: "ic_mldsa87_public_key",
            args: vec![
                Arg::new("seed", In, seed()),
                Arg::new("pk", Out, vec![0; IC_MLDSA87_PUBLIC_KEY_LEN]),
            ],
            call: |a| {
                let (s, o) = a.split_at_mut(1);
                // SAFETY: every pointer is valid for its length.
                unsafe { ic_mldsa87_public_key(s[0].p(), s[0].n(), o[0].m(), o[0].n()) }
            },
        },
        Case {
            name: "ic_mldsa87_sign",
            args: vec![
                Arg::new("seed", In, seed()),
                Arg::new("msg", Opt, MSG.to_vec()),
                Arg::new("ctx", Opt, b"ctx".to_vec()),
                Arg::new("sig", Out, vec![0; IC_MLDSA87_SIGNATURE_LEN]),
            ],
            call: |a| {
                let (i, o) = a.split_at_mut(3);
                // SAFETY: every pointer is valid for its length.
                unsafe {
                    ic_mldsa87_sign(
                        i[0].p(),
                        i[0].n(),
                        i[1].p(),
                        i[1].n(),
                        i[2].p(),
                        i[2].n(),
                        IC_SIGN_HEDGED,
                        o[0].m(),
                        o[0].n(),
                    )
                }
            },
        },
        Case {
            name: "ic_mldsa87_sign_expanded",
            args: vec![
                Arg::new("sk", In, mldsa_sk()),
                Arg::new("msg", Opt, MSG.to_vec()),
                Arg::new("ctx", Opt, b"ctx".to_vec()),
                Arg::new("sig", Out, vec![0; IC_MLDSA87_SIGNATURE_LEN]),
            ],
            call: |a| {
                let (i, o) = a.split_at_mut(3);
                // SAFETY: every pointer is valid for its length.
                unsafe {
                    ic_mldsa87_sign_expanded(
                        i[0].p(),
                        i[0].n(),
                        i[1].p(),
                        i[1].n(),
                        i[2].p(),
                        i[2].n(),
                        IC_SIGN_DETERMINISTIC,
                        o[0].m(),
                        o[0].n(),
                    )
                }
            },
        },
        Case {
            name: "ic_mldsa87_verify",
            args: vec![
                Arg::new("pk", In, mldsa_pk()),
                Arg::new("msg", Opt, MSG.to_vec()),
                Arg::new("ctx", Opt, CTX.to_vec()),
                Arg::new("sig", In, mldsa_sig()),
            ],
            // SAFETY: every pointer is valid for its length.
            call: |a| unsafe {
                ic_mldsa87_verify(
                    a[0].p(),
                    a[0].n(),
                    a[1].p(),
                    a[1].n(),
                    a[2].p(),
                    a[2].n(),
                    a[3].p(),
                    a[3].n(),
                )
            },
        },
        Case {
            name: "ic_p384_generate",
            args: vec![
                Arg::new("scalar", Out, vec![0; 48]),
                Arg::new("pk", Out, vec![0; 97]),
            ],
            call: |a| {
                let (s, p) = a.split_at_mut(1);
                // SAFETY: every pointer is valid for its length.
                unsafe { ic_p384_generate(s[0].m(), s[0].n(), p[0].m(), p[0].n()) }
            },
        },
        Case {
            name: "ic_p384_public_key",
            args: vec![
                Arg::new("scalar", In, scalar()),
                Arg::new("pk", Out, vec![0; 97]),
            ],
            call: |a| {
                let (s, p) = a.split_at_mut(1);
                // SAFETY: every pointer is valid for its length.
                unsafe { ic_p384_public_key(s[0].p(), s[0].n(), p[0].m(), p[0].n()) }
            },
        },
        Case {
            name: "ic_p384_public_key_compressed",
            args: vec![
                Arg::new("scalar", In, scalar()),
                Arg::new("pk", Out, vec![0; 49]),
            ],
            call: |a| {
                let (s, p) = a.split_at_mut(1);
                // SAFETY: every pointer is valid for its length.
                unsafe { ic_p384_public_key_compressed(s[0].p(), s[0].n(), p[0].m(), p[0].n()) }
            },
        },
        Case {
            name: "ic_p384_sign",
            args: vec![
                Arg::new("scalar", In, scalar()),
                Arg::new("msg", Opt, MSG.to_vec()),
                Arg::new("sig", Out, vec![0; 96]),
            ],
            call: |a| {
                let (i, o) = a.split_at_mut(2);
                // SAFETY: every pointer is valid for its length.
                unsafe { ic_p384_sign(i[0].p(), i[0].n(), i[1].p(), i[1].n(), o[0].m(), o[0].n()) }
            },
        },
        Case {
            name: "ic_p384_verify",
            args: vec![
                Arg::new("pk", In, p384_pk()).bad(&[96, 98, 48, 50, 0]),
                Arg::new("msg", Opt, MSG.to_vec()),
                Arg::new("sig", In, p384_sig()),
            ],
            // SAFETY: every pointer is valid for its length.
            call: |a| unsafe {
                ic_p384_verify(a[0].p(), a[0].n(), a[1].p(), a[1].n(), a[2].p(), a[2].n())
            },
        },
        Case {
            name: "ic_mldsa87_p384_sign",
            args: vec![
                Arg::new("mldsa_seed", In, seed()),
                Arg::new("p384_scalar", In, scalar()),
                Arg::new("msg", Opt, MSG.to_vec()),
                Arg::new("ctx", Opt, b"ctx".to_vec()),
                Arg::new("mldsa_sig", Out, vec![0; IC_MLDSA87_SIGNATURE_LEN]),
                Arg::new("p384_sig", Out, vec![0; 96]),
            ],
            call: |a| {
                let (i, o) = a.split_at_mut(4);
                let (m, p) = o.split_at_mut(1);
                // SAFETY: every pointer is valid for its length.
                unsafe {
                    ic_mldsa87_p384_sign(
                        i[0].p(),
                        i[0].n(),
                        i[1].p(),
                        i[1].n(),
                        i[2].p(),
                        i[2].n(),
                        i[3].p(),
                        i[3].n(),
                        IC_SIGN_HEDGED,
                        m[0].m(),
                        m[0].n(),
                        p[0].m(),
                        p[0].n(),
                    )
                }
            },
        },
        Case {
            name: "ic_mldsa87_p384_verify",
            args: vec![
                Arg::new("mldsa_pk", In, mldsa_pk()),
                Arg::new("p384_pk", In, p384_pk()).bad(&[96, 98, 48, 50, 0]),
                Arg::new("msg", Opt, MSG.to_vec()),
                Arg::new("ctx", Opt, CTX.to_vec()),
                Arg::new("mldsa_sig", In, mldsa_sig()),
                Arg::new("p384_sig", In, p384_sig()),
            ],
            // SAFETY: every pointer is valid for its length.
            call: |a| unsafe {
                ic_mldsa87_p384_verify(
                    a[0].p(),
                    a[0].n(),
                    a[1].p(),
                    a[1].n(),
                    a[2].p(),
                    a[2].n(),
                    a[3].p(),
                    a[3].n(),
                    a[4].p(),
                    a[4].n(),
                    a[5].p(),
                    a[5].n(),
                )
            },
        },
    ];
    #[cfg(not(ic_approved_only))]
    {
        let (sk, pk) = composite_keys();
        let mut sig = vec![0u8; IC_COMPOSITE_MAX_SIGNATURE_LEN];
        let mut rng = ic_drbg::Rng::from_os().unwrap();
        let n = ic_sig::composite::sign(
            ic_sig::composite::Composite::MlDsa87EcdsaP384Sha512,
            &sk,
            MSG,
            b"ctx",
            &mut rng,
            &mut sig,
        )
        .unwrap();
        sig.truncate(n);
        let max = IC_COMPOSITE_MAX_SIGNATURE_LEN;
        v.extend([
            Case {
                name: "ic_composite_generate",
                args: vec![
                    Arg::new("sk", Out, vec![0; IC_COMPOSITE_PRIVATE_KEY_LEN]),
                    Arg::new("pk", Out, vec![0; IC_COMPOSITE_PUBLIC_KEY_LEN]),
                ],
                call: |a| {
                    let (s, p) = a.split_at_mut(1);
                    // SAFETY: every pointer is valid for its length.
                    unsafe { ic_composite_generate(s[0].m(), s[0].n(), p[0].m(), p[0].n()) }
                },
            },
            Case {
                name: "ic_composite_public_key",
                args: vec![
                    Arg::new("sk", In, sk.clone()),
                    Arg::new("pk", Out, vec![0; IC_COMPOSITE_PUBLIC_KEY_LEN]),
                ],
                call: |a| {
                    let (s, p) = a.split_at_mut(1);
                    // SAFETY: every pointer is valid for its length.
                    unsafe { ic_composite_public_key(s[0].p(), s[0].n(), p[0].m(), p[0].n()) }
                },
            },
            Case {
                name: "ic_composite_sign",
                args: vec![
                    Arg::new("sk", In, sk),
                    Arg::new("msg", Opt, MSG.to_vec()),
                    Arg::new("ctx", Opt, b"ctx".to_vec()),
                    // Longer than needed is fine; shorter is not.
                    Arg::new("sig", Out, vec![0; max]).bad(&[max - 1, 0]),
                ],
                call: |a| {
                    let (i, o) = a.split_at_mut(3);
                    let mut written = usize::MAX;
                    // SAFETY: every pointer is valid for its length.
                    let code = unsafe {
                        ic_composite_sign(
                            i[0].p(),
                            i[0].n(),
                            i[1].p(),
                            i[1].n(),
                            i[2].p(),
                            i[2].n(),
                            o[0].m(),
                            o[0].n(),
                            &mut written,
                        )
                    };
                    if code == IC_OK {
                        assert!(written > IC_MLDSA87_SIGNATURE_LEN && written <= o[0].n());
                    } else if code != IC_ERR_NULL {
                        assert_eq!(written, 0, "the length is 0 on failure");
                    }
                    code
                },
            },
            Case {
                name: "ic_composite_verify",
                args: vec![
                    Arg::new("pk", In, pk),
                    Arg::new("msg", Opt, MSG.to_vec()),
                    Arg::new("ctx", Opt, b"ctx".to_vec()),
                    Arg::new("sig", In, sig).bad(&[IC_MLDSA87_SIGNATURE_LEN, max + 1, 0]),
                ],
                // SAFETY: every pointer is valid for its length.
                call: |a| unsafe {
                    ic_composite_verify(
                        a[0].p(),
                        a[0].n(),
                        a[1].p(),
                        a[1].n(),
                        a[2].p(),
                        a[2].n(),
                        a[3].p(),
                        a[3].n(),
                    )
                },
            },
        ]);
    }
    v
}

#[test]
fn every_function_succeeds_on_valid_arguments() {
    let cases = cases();
    for case in &cases {
        let mut args = case.args.clone();
        assert_eq!(run(case, &mut args), IC_OK, "{}", case.name);
        for a in args.iter().filter(|a| a.kind == Kind::Out) {
            assert!(
                a.bytes.iter().any(|&b| b != FILL),
                "{}: {} not written",
                case.name,
                a.name
            );
        }
    }
    let expected = if cfg!(ic_approved_only) { 13 } else { 17 };
    assert_eq!(cases.len(), expected, "every fallible function is a case");
}

#[test]
fn every_null_pointer_is_refused() {
    let mut checked = 0;
    for case in &cases() {
        for i in 0..case.args.len() {
            let mut args = case.args.clone();
            args[i].null = true;
            let code = run(case, &mut args);
            if args[i].kind == Kind::Opt {
                // Null with a non-zero length.
                if !args[i].bytes.is_empty() {
                    assert_eq!(code, IC_ERR_NULL, "{}: {} null", case.name, args[i].name);
                }
                // Null and empty is the empty message or context.
                let mut args = case.args.clone();
                args[i].null = true;
                args[i].bytes.clear();
                let code = run(case, &mut args);
                assert!(
                    code == IC_OK || code == IC_ERR_VERIFY,
                    "{}: {} null and empty: {code}",
                    case.name,
                    args[i].name
                );
            } else {
                assert_eq!(code, IC_ERR_NULL, "{}: {} null", case.name, args[i].name);
            }
            checked += 1;
        }
    }
    assert!(checked >= 50, "only {checked} pointers");
}

#[test]
fn every_wrong_length_is_refused_and_outputs_are_zeroed() {
    let mut checked = 0;
    for case in &cases() {
        for i in 0..case.args.len() {
            for &bad in &case.args[i].bad {
                let mut args = case.args.clone();
                args[i].bytes.resize(bad, 0);
                let code = run(case, &mut args);
                assert_eq!(
                    code, IC_ERR_LENGTH,
                    "{}: {} of {bad} bytes",
                    case.name, args[i].name
                );
                for a in args.iter().filter(|a| a.kind == Kind::Out) {
                    assert!(
                        a.bytes.iter().all(|&b| b == 0),
                        "{}: {} not zeroed after a refused call",
                        case.name,
                        a.name
                    );
                }
                checked += 1;
            }
        }
    }
    assert!(checked >= 80, "only {checked} lengths");
}

#[test]
fn overlapping_buffers_are_refused() {
    let seed = seed();
    let mut buf = vec![0u8; IC_MLDSA87_PUBLIC_KEY_LEN + IC_MLDSA87_SECRET_KEY_LEN];
    let p = buf.as_mut_ptr();
    // SAFETY: both ranges lie inside `buf`; they overlap by one byte, which
    // is what must be refused before either is made a slice.
    let code = unsafe {
        ic_mldsa87_keypair(
            seed.as_ptr(),
            32,
            p,
            IC_MLDSA87_PUBLIC_KEY_LEN,
            p.add(IC_MLDSA87_PUBLIC_KEY_LEN - 1),
            IC_MLDSA87_SECRET_KEY_LEN,
        )
    };
    assert_eq!(code, IC_ERR_OVERLAP);

    // An output over its own input.
    let mut both = scalar();
    both.resize(97, 0);
    let q = both.as_mut_ptr();
    // SAFETY: both ranges lie inside `both`.
    assert_eq!(unsafe { ic_p384_public_key(q, 48, q, 97) }, IC_ERR_OVERLAP);

    // Adjacent is not overlapping.
    // SAFETY: both ranges lie inside `buf`, and are disjoint.
    let code = unsafe {
        ic_mldsa87_keypair(
            seed.as_ptr(),
            32,
            p,
            IC_MLDSA87_PUBLIC_KEY_LEN,
            p.add(IC_MLDSA87_PUBLIC_KEY_LEN),
            IC_MLDSA87_SECRET_KEY_LEN,
        )
    };
    assert_eq!(code, IC_OK);
}

#[test]
fn unknown_flags_and_long_contexts_are_refused() {
    let mut sig = vec![0u8; IC_MLDSA87_SIGNATURE_LEN];
    let long = [0u8; 256];
    // SAFETY: valid buffers of the stated lengths.
    unsafe {
        assert_eq!(
            ic_mldsa87_sign(
                seed().as_ptr(),
                32,
                MSG.as_ptr(),
                MSG.len(),
                null(),
                0,
                2,
                sig.as_mut_ptr(),
                sig.len()
            ),
            IC_ERR_INVALID
        );
        assert_eq!(
            ic_mldsa87_sign(
                seed().as_ptr(),
                32,
                MSG.as_ptr(),
                MSG.len(),
                long.as_ptr(),
                256,
                0,
                sig.as_mut_ptr(),
                sig.len()
            ),
            IC_ERR_INVALID
        );
        assert_eq!(
            ic_mldsa87_sign(
                seed().as_ptr(),
                32,
                MSG.as_ptr(),
                MSG.len(),
                long.as_ptr(),
                255,
                0,
                sig.as_mut_ptr(),
                sig.len()
            ),
            IC_OK
        );
        let pk = mldsa_pk();
        assert_eq!(
            ic_mldsa87_verify(
                pk.as_ptr(),
                pk.len(),
                MSG.as_ptr(),
                MSG.len(),
                long.as_ptr(),
                255,
                sig.as_ptr(),
                sig.len()
            ),
            IC_OK
        );
        assert_eq!(
            ic_mldsa87_verify(
                pk.as_ptr(),
                pk.len(),
                MSG.as_ptr(),
                MSG.len(),
                long.as_ptr(),
                256,
                sig.as_ptr(),
                sig.len()
            ),
            IC_ERR_INVALID
        );
    }
}

// -- Round trips and the ordinary APIs ---------------------------------------

#[test]
fn mldsa87_agrees_with_ic_mldsa_both_ways() {
    let mut pk = vec![0u8; IC_MLDSA87_PUBLIC_KEY_LEN];
    let mut sk = vec![0u8; IC_MLDSA87_SECRET_KEY_LEN];
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe {
        ic_mldsa87_keypair(
            seed().as_ptr(),
            32,
            pk.as_mut_ptr(),
            pk.len(),
            sk.as_mut_ptr(),
            sk.len(),
        )
    };
    assert_eq!(code, IC_OK);
    assert_eq!(pk, mldsa_pk());
    assert_eq!(sk, mldsa_sk());

    // Deterministic from the seed, and from the expanded key, is
    // sign87::sign_deterministic.
    let (mut a, mut b) = (
        vec![0u8; IC_MLDSA87_SIGNATURE_LEN],
        vec![0u8; IC_MLDSA87_SIGNATURE_LEN],
    );
    // SAFETY: valid buffers of the stated lengths.
    unsafe {
        assert_eq!(
            ic_mldsa87_sign(
                seed().as_ptr(),
                32,
                MSG.as_ptr(),
                MSG.len(),
                null(),
                0,
                IC_SIGN_DETERMINISTIC,
                a.as_mut_ptr(),
                a.len()
            ),
            IC_OK
        );
        assert_eq!(
            ic_mldsa87_sign_expanded(
                sk.as_ptr(),
                sk.len(),
                MSG.as_ptr(),
                MSG.len(),
                null(),
                0,
                IC_SIGN_DETERMINISTIC,
                b.as_mut_ptr(),
                b.len()
            ),
            IC_OK
        );
    }
    assert_eq!(a, mldsa_sig());
    assert_eq!(b, mldsa_sig());

    // Hedged signatures differ from each other and verify under ic_mldsa.
    let (mut h1, mut h2) = (
        vec![0u8; IC_MLDSA87_SIGNATURE_LEN],
        vec![0u8; IC_MLDSA87_SIGNATURE_LEN],
    );
    // SAFETY: valid buffers of the stated lengths.
    unsafe {
        assert_eq!(
            ic_mldsa87_sign(
                seed().as_ptr(),
                32,
                MSG.as_ptr(),
                MSG.len(),
                b"c".as_ptr(),
                1,
                IC_SIGN_HEDGED,
                h1.as_mut_ptr(),
                h1.len()
            ),
            IC_OK
        );
        assert_eq!(
            ic_mldsa87_sign(
                seed().as_ptr(),
                32,
                MSG.as_ptr(),
                MSG.len(),
                b"c".as_ptr(),
                1,
                IC_SIGN_HEDGED,
                h2.as_mut_ptr(),
                h2.len()
            ),
            IC_OK
        );
    }
    assert_ne!(h1, h2, "hedged signing draws fresh randomness");
    let pk_arr: &[u8; IC_MLDSA87_PUBLIC_KEY_LEN] = (&pk[..]).try_into().unwrap();
    for h in [&h1, &h2] {
        assert!(sign87::verify(pk_arr, MSG, b"c", h[..].try_into().unwrap()));
        assert!(
            !sign87::verify(pk_arr, MSG, b"", h[..].try_into().unwrap()),
            "context bound"
        );
    }

    // ic_mldsa's signature verifies through the FFI, and a flipped bit, a
    // different message or a different context does not.
    let theirs = mldsa_sig();
    let verify = |msg: &[u8], ctx: &[u8], sig: &[u8]| {
        // SAFETY: valid buffers of the stated lengths.
        unsafe {
            ic_mldsa87_verify(
                pk.as_ptr(),
                pk.len(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                sig.as_ptr(),
                sig.len(),
            )
        }
    };
    assert_eq!(verify(MSG, CTX, &theirs), IC_OK);
    assert_eq!(verify(b"other", CTX, &theirs), IC_ERR_VERIFY);
    assert_eq!(verify(MSG, b"x", &theirs), IC_ERR_VERIFY);
    for at in [0, 1000, IC_MLDSA87_SIGNATURE_LEN - 1] {
        let mut bad = theirs.clone();
        bad[at] ^= 1;
        assert_eq!(verify(MSG, CTX, &bad), IC_ERR_VERIFY, "bit flipped at {at}");
    }
}

fn ffi_p384_sign(scalar: &[u8], msg: &[u8]) -> [u8; 96] {
    let mut sig = [0u8; 96];
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe {
        ic_p384_sign(
            scalar.as_ptr(),
            scalar.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_mut_ptr(),
            96,
        )
    };
    assert_eq!(code, IC_OK);
    sig
}

fn ffi_p384_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> i32 {
    // SAFETY: valid buffers of the stated lengths.
    unsafe {
        ic_p384_verify(
            pk.as_ptr(),
            pk.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
        )
    }
}

#[test]
fn p384_agrees_with_ic_ec_both_ways_and_signs_low_s() {
    let (mut pk, mut pkc) = ([0u8; 97], [0u8; 49]);
    // SAFETY: valid buffers of the stated lengths.
    unsafe {
        assert_eq!(
            ic_p384_public_key(scalar().as_ptr(), 48, pk.as_mut_ptr(), 97),
            IC_OK
        );
        assert_eq!(
            ic_p384_public_key_compressed(scalar().as_ptr(), 48, pkc.as_mut_ptr(), 49),
            IC_OK
        );
    }
    assert_eq!(pk.to_vec(), p384_pk());
    let mut want_c = [0u8; 49];
    EcdsaP384Sha384::public_key_compressed(&scalar(), &mut want_c).unwrap();
    assert_eq!(pkc, want_c);

    let mut high_seen = 0;
    for i in 0..48u8 {
        let msg = [i; 17];
        let ours = ffi_p384_sign(&scalar(), &msg);
        assert!(
            EcdsaP384Sha384::has_low_s(&ours).unwrap(),
            "message {i}: high s"
        );
        // It is ic_ec's RFC 6979 signature, normalized.
        let mut theirs = [0u8; 96];
        EcdsaP384Sha384::sign(&scalar(), &msg, &mut theirs).unwrap();
        if !EcdsaP384Sha384::has_low_s(&theirs).unwrap() {
            high_seen += 1;
        }
        let mut normalized = theirs;
        EcdsaP384Sha384::normalize_s(&mut normalized).unwrap();
        assert_eq!(ours, normalized, "message {i}");
        // Ours verifies under ic_ec; theirs, high or low, through the FFI,
        // under either key form.
        EcdsaP384Sha384::verify(&pk, &msg, &ours).unwrap();
        assert_eq!(ffi_p384_verify(&pk, &msg, &theirs), IC_OK);
        assert_eq!(ffi_p384_verify(&pkc, &msg, &theirs), IC_OK);
        assert_eq!(ffi_p384_verify(&pkc, &msg, &ours), IC_OK);
        let mut bad = ours;
        bad[usize::from(i) % 96] ^= 0x80;
        assert_eq!(ffi_p384_verify(&pk, &msg, &bad), IC_ERR_VERIFY);
        assert_eq!(ffi_p384_verify(&pk, b"other", &ours), IC_ERR_VERIFY);
    }
    // About half of RFC 6979's signatures are high-s, so normalization was
    // exercised, not assumed.
    assert!(high_seen >= 10, "only {high_seen} high-s signatures in 48");
}

/// The group order of P-384 (FIPS 186-5 refers to SP 800-186, section
/// 3.2.1.4, for it), big-endian. Checked below rather than trusted: n-1
/// must give the negation of the generator.
const N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

#[test]
fn a_scalar_is_accepted_exactly_in_one_to_n_minus_one() {
    let n = unhex(N);
    let mut n_minus_1 = n.clone();
    n_minus_1[47] -= 1;
    let mut n_plus_1 = n.clone();
    n_plus_1[47] += 1;
    let mut one = vec![0u8; 48];
    one[47] = 1;
    let pk_of = |s: &[u8]| {
        let mut pk = [0xa5u8; 97];
        // SAFETY: valid buffers of the stated lengths.
        let code = unsafe { ic_p384_public_key(s.as_ptr(), 48, pk.as_mut_ptr(), 97) };
        (code, pk)
    };
    for bad in [vec![0u8; 48], n.clone(), n_plus_1, vec![0xff; 48]] {
        let (code, pk) = pk_of(&bad);
        assert_eq!(code, IC_ERR_INVALID);
        assert!(pk.iter().all(|&b| b == 0), "a refused key leaves zeros");
    }
    let (c1, g) = pk_of(&one);
    let (c2, minus_g) = pk_of(&n_minus_1);
    assert_eq!((c1, c2), (IC_OK, IC_OK));
    assert_eq!(g[..49], minus_g[..49], "same x");
    assert_ne!(
        g[49..],
        minus_g[49..],
        "opposite y: n-1 is -1, so N is the order"
    );
}

#[test]
fn generated_p384_keys_are_valid_and_fresh() {
    let gen = || {
        let (mut s, mut p) = ([0u8; 48], [0u8; 97]);
        // SAFETY: valid buffers of the stated lengths.
        let code = unsafe { ic_p384_generate(s.as_mut_ptr(), 48, p.as_mut_ptr(), 97) };
        assert_eq!(code, IC_OK);
        (s, p)
    };
    let (s1, p1) = gen();
    let (s2, _) = gen();
    assert_ne!(s1, s2);
    let mut want = [0u8; 97];
    EcdsaP384Sha384::public_key(&s1, &mut want).unwrap();
    assert_eq!(p1, want);

    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    // SAFETY: valid buffers of the stated lengths.
    unsafe {
        assert_eq!(ic_random_seed(a.as_mut_ptr(), 32), IC_OK);
        assert_eq!(ic_random_seed(b.as_mut_ptr(), 32), IC_OK);
    }
    assert_ne!(a, b);
}

#[test]
fn the_pair_is_both_signatures_and_requires_both() {
    let (mpk, ppk) = (mldsa_pk(), p384_pk());
    let (mut ms, mut ps) = (vec![0u8; IC_MLDSA87_SIGNATURE_LEN], [0u8; 96]);
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe {
        ic_mldsa87_p384_sign(
            seed().as_ptr(),
            32,
            scalar().as_ptr(),
            48,
            MSG.as_ptr(),
            MSG.len(),
            null(),
            0,
            IC_SIGN_DETERMINISTIC,
            ms.as_mut_ptr(),
            ms.len(),
            ps.as_mut_ptr(),
            96,
        )
    };
    assert_eq!(code, IC_OK);
    // Each half is the single-algorithm call's output.
    assert_eq!(ms, mldsa_sig());
    assert_eq!(ps, ffi_p384_sign(&scalar(), MSG));

    let verify = |ms: &[u8], ps: &[u8], ppk: &[u8]| {
        // SAFETY: valid buffers of the stated lengths.
        unsafe {
            ic_mldsa87_p384_verify(
                mpk.as_ptr(),
                mpk.len(),
                ppk.as_ptr(),
                ppk.len(),
                MSG.as_ptr(),
                MSG.len(),
                null(),
                0,
                ms.as_ptr(),
                ms.len(),
                ps.as_ptr(),
                ps.len(),
            )
        }
    };
    assert_eq!(verify(&ms, &ps, &ppk), IC_OK);
    let (mut bad_m, mut bad_p) = (ms.clone(), ps);
    bad_m[5] ^= 1;
    bad_p[5] ^= 1;
    assert_eq!(
        verify(&bad_m, &ps, &ppk),
        IC_ERR_VERIFY,
        "ML-DSA half wrong"
    );
    assert_eq!(verify(&ms, &bad_p, &ppk), IC_ERR_VERIFY, "P-384 half wrong");
    assert_eq!(verify(&bad_m, &bad_p, &ppk), IC_ERR_VERIFY);
    // The other P-384 key form.
    let mut pkc = [0u8; 49];
    EcdsaP384Sha384::public_key_compressed(&scalar(), &mut pkc).unwrap();
    assert_eq!(verify(&ms, &ps, &pkc), IC_OK);

    // A bad scalar fails the pair and leaves both outputs zero.
    let zero_scalar = [0u8; 48];
    ms.fill(FILL);
    let mut ps2 = [FILL; 96];
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe {
        ic_mldsa87_p384_sign(
            seed().as_ptr(),
            32,
            zero_scalar.as_ptr(),
            48,
            MSG.as_ptr(),
            MSG.len(),
            null(),
            0,
            IC_SIGN_HEDGED,
            ms.as_mut_ptr(),
            ms.len(),
            ps2.as_mut_ptr(),
            96,
        )
    };
    assert_eq!(code, IC_ERR_INVALID);
    assert!(ms.iter().all(|&b| b == 0) && ps2.iter().all(|&b| b == 0));
}

#[cfg(not(ic_approved_only))]
#[test]
fn the_composite_agrees_with_ic_sig_both_ways() {
    use ic_sig::composite::{self, Composite};
    const ALG: Composite = Composite::MlDsa87EcdsaP384Sha512;
    let (sk, pk) = composite_keys();
    let mut derived = vec![0u8; IC_COMPOSITE_PUBLIC_KEY_LEN];
    composite::public_key(ALG, &sk, &mut derived).unwrap();
    assert_eq!(derived, pk);

    let mut sig = vec![0u8; IC_COMPOSITE_MAX_SIGNATURE_LEN + 7];
    let mut n = 0usize;
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe {
        ic_composite_sign(
            sk.as_ptr(),
            sk.len(),
            MSG.as_ptr(),
            MSG.len(),
            b"ctx".as_ptr(),
            3,
            sig.as_mut_ptr(),
            sig.len(),
            &mut n,
        )
    };
    assert_eq!(code, IC_OK);
    composite::verify(ALG, &pk, MSG, b"ctx", &sig[..n]).unwrap();
    assert!(composite::verify(ALG, &pk, MSG, b"", &sig[..n]).is_err());

    let mut rng = ic_drbg::Rng::from_os().unwrap();
    let mut theirs = vec![0u8; IC_COMPOSITE_MAX_SIGNATURE_LEN];
    let m = composite::sign(ALG, &sk, MSG, b"", &mut rng, &mut theirs).unwrap();
    let verify = |sig: &[u8], ctx: &[u8]| {
        // SAFETY: valid buffers of the stated lengths.
        unsafe {
            ic_composite_verify(
                pk.as_ptr(),
                pk.len(),
                MSG.as_ptr(),
                MSG.len(),
                ctx.as_ptr(),
                ctx.len(),
                sig.as_ptr(),
                sig.len(),
            )
        }
    };
    assert_eq!(verify(&theirs[..m], b""), IC_OK);
    assert_eq!(verify(&theirs[..m], b"ctx"), IC_ERR_VERIFY);
    let mut bad = theirs[..m].to_vec();
    bad[m - 1] ^= 1;
    assert_eq!(verify(&bad, b""), IC_ERR_VERIFY, "ECDSA half altered");
    let mut bad = theirs[..m].to_vec();
    bad[0] ^= 1;
    assert_eq!(verify(&bad, b""), IC_ERR_VERIFY, "ML-DSA half altered");
}

#[cfg(ic_approved_only)]
#[test]
fn the_composite_is_absent_from_an_approved_only_build() {
    assert_eq!(ic_ffi_capabilities() & IC_CAP_COMPOSITE_MLDSA87_P384, 0);
    let (mut sk, mut pk) = ([FILL; 96], [FILL; IC_COMPOSITE_PUBLIC_KEY_LEN]);
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe { ic_composite_generate(sk.as_mut_ptr(), 96, pk.as_mut_ptr(), pk.len()) };
    assert_eq!(code, IC_ERR_UNSUPPORTED);
    assert!(sk.iter().all(|&b| b == 0));
}

#[test]
fn version_and_capabilities() {
    assert_eq!(ic_ffi_abi_version(), IC_FFI_ABI_VERSION);
    let caps = ic_ffi_capabilities();
    for bit in [
        IC_CAP_MLDSA87,
        IC_CAP_ECDSA_P384,
        IC_CAP_MLDSA87_P384_PAIR,
        IC_CAP_OS_RANDOM,
    ] {
        assert_ne!(caps & bit, 0, "{bit:#x}");
    }
    assert_eq!(caps & IC_CAP_JNI != 0, cfg!(feature = "jni"));
    assert_eq!(caps & IC_CAP_APPROVED_ONLY != 0, cfg!(ic_approved_only));
    // SAFETY: a static NUL-terminated string.
    let v = unsafe { core::ffi::CStr::from_ptr(ic_ffi_version()) };
    assert_eq!(v.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
}
