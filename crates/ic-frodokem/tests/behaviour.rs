//! FrodoKEM-1344's behaviour where the known-answer tests do not reach: the
//! KAT files hold only valid ciphertexts, so they never exercise implicit
//! rejection, and they never pass a buffer of the wrong length. Each test
//! here checks a rule of section 7.3, or of this crate's API, rather than a
//! value.

#![cfg(not(ic_approved_only))]

use ic_core::ErrorKind;
use ic_frodokem::{
    FrodoKem1344Aes, FrodoKem1344Shake, CIPHERTEXT_LEN, PUBLIC_KEY_LEN, SECRET_KEY_LEN,
    SHARED_SECRET_LEN,
};

/// Bytes of `c1`, then of `c2`; the salt is the rest of the ciphertext.
const C1_LEN: usize = 2 * 8 * 1344;
const C2_LEN: usize = 2 * 8 * 8;

type Keygen = fn(&mut ic_drbg::Rng, &mut [u8], &mut [u8]) -> ic_core::Result<()>;
type Encaps = fn(&mut ic_drbg::Rng, &[u8], &mut [u8], &mut [u8]) -> ic_core::Result<()>;
type Decaps = fn(&[u8], &[u8], &mut [u8]) -> ic_core::Result<()>;

/// One variant's slice API.
struct Variant {
    name: &'static str,
    keygen: Keygen,
    encaps: Encaps,
    decaps: Decaps,
}

const VARIANTS: [Variant; 2] = [
    Variant {
        name: "shake",
        keygen: FrodoKem1344Shake::keygen_slices::<ic_drbg::Rng>,
        encaps: FrodoKem1344Shake::encapsulate_slices::<ic_drbg::Rng>,
        decaps: FrodoKem1344Shake::decapsulate_slices,
    },
    Variant {
        name: "aes",
        keygen: FrodoKem1344Aes::keygen_slices::<ic_drbg::Rng>,
        encaps: FrodoKem1344Aes::encapsulate_slices::<ic_drbg::Rng>,
        decaps: FrodoKem1344Aes::decapsulate_slices,
    },
];

fn rng(label: &[u8]) -> ic_drbg::Rng {
    ic_drbg::Rng::from_entropy(&[0x42u8; 32], label).unwrap()
}

/// A fresh key pair, a ciphertext to it and its shared secret.
struct Session {
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: [u8; SHARED_SECRET_LEN],
}

fn session(v: &Variant, label: &[u8]) -> Session {
    let mut r = rng(label);
    let mut pk = vec![0u8; PUBLIC_KEY_LEN];
    let mut sk = vec![0u8; SECRET_KEY_LEN];
    (v.keygen)(&mut r, &mut pk, &mut sk).unwrap();
    assert_eq!(
        &sk[32..32 + PUBLIC_KEY_LEN],
        &pk[..],
        "the secret key carries pk"
    );
    let mut ct = vec![0u8; CIPHERTEXT_LEN];
    let mut ss = [0u8; SHARED_SECRET_LEN];
    (v.encaps)(&mut r, &pk, &mut ct, &mut ss).unwrap();
    let mut got = [0u8; SHARED_SECRET_LEN];
    (v.decaps)(&sk, &ct, &mut got).unwrap();
    assert_eq!(got, ss, "{}: a valid ciphertext decapsulates", v.name);
    Session { sk, ct, ss }
}

/// The implicit-rejection secret of section 7.3, computed here from its
/// definition and nothing in the crate: `SHAKE256(c1 || c2 || salt || s,
/// 256)`, with `s` the first 32 bytes of the secret key.
fn rejection(sk: &[u8], ct: &[u8]) -> [u8; SHARED_SECRET_LEN] {
    let mut input = ct.to_vec();
    input.extend_from_slice(&sk[..32]);
    let mut out = [0u8; SHARED_SECRET_LEN];
    ic_hash::Shake256::xof(&input, &mut out).unwrap();
    out
}

fn decapsulated(v: &Variant, sk: &[u8], ct: &[u8]) -> [u8; SHARED_SECRET_LEN] {
    let mut out = [0u8; SHARED_SECRET_LEN];
    (v.decaps)(sk, ct, &mut out).unwrap();
    out
}

/// Offset of `S^T` in the secret key: after `s` and the public key.
const SK_ST: usize = 32 + PUBLIC_KEY_LEN;

/// Columns `j` of `S` whose eight entries are all even. Adding 2^15 to
/// entry `(k, j)` of `B'` adds `2^15 * S[j, l]` to each `M[k, l]`, which is
/// 0 mod 2^16 exactly when every `S[j, l]` is even: such a change leaves
/// the decoded message, and so the re-encryption, untouched, and only the
/// comparison can see it. About one column in 256 qualifies.
fn even_columns(sk: &[u8]) -> Vec<usize> {
    let st = &sk[SK_ST..SK_ST + 2 * 8 * 1344];
    (0..1344)
        .filter(|&j| (0..8).all(|l| st[2 * (l * 1344 + j)] & 1 == 0))
        .collect()
}

/// A ciphertext that differs from a valid one only in the most significant
/// bit of one 16-bit entry is rejected. Saarinen (2020) found the designers'
/// `ct_verify` folding each 16-bit difference to its low byte's sign, so a
/// difference confined to some bits of an entry passed; such a ciphertext
/// must give the implicit-rejection secret, not the real one. Pack writes an
/// entry's top bit first (section 6.2), so it is bit 7 of the entry's first
/// byte.
///
/// Most such flips change the decoded message, and are then rejected
/// whatever the comparison does. The ones that test the comparison are in a
/// column of `B'` whose column of `S` is all even (see [`even_columns`]),
/// where the message decodes as before; the session is drawn until it has
/// one. A flip of an entry's lowest bit, which the error tolerance usually
/// absorbs, is tried too.
#[test]
fn a_difference_only_in_an_entrys_top_bit_is_rejected() {
    for v in &VARIANTS {
        let mut label = 0u8;
        let (s, columns) = loop {
            let s = session(v, &[b't', b'o', b'p', label]);
            let columns = even_columns(&s.sk);
            if !columns.is_empty() {
                break (s, columns);
            }
            label += 1;
        };
        let mut flips = vec![
            (0, 0x80u8),
            (C1_LEN - 2, 0x80),
            (C1_LEN, 0x80),
            (C1_LEN + C2_LEN - 2, 0x80),
            (C1_LEN + 1, 0x01),
            (2 * 5000 + 1, 0x01),
        ];
        for (k, j) in [(0, columns[0]), (7, columns[columns.len() - 1])] {
            flips.push((2 * (k * 1344 + j), 0x80));
        }
        for (at, mask) in flips {
            let mut ct = s.ct.clone();
            ct[at] ^= mask;
            let got = decapsulated(v, &s.sk, &ct);
            assert_ne!(got, s.ss, "{}: byte {at} ^ {mask:#x} was accepted", v.name);
            assert_eq!(
                got,
                rejection(&s.sk, &ct),
                "{}: byte {at} ^ {mask:#x}",
                v.name
            );
        }
    }
}

/// Tampering with the salt, `c1` or `c2` each gives `SHAKE256(c1 || c2 ||
/// salt || s)` over the tampered ciphertext, computed independently, and
/// that differs from the real secret and from one tampering to the next. The
/// salt enters `seedSE' || k'` (section 7.3), so changing it alone changes
/// the re-encryption and must be caught too.
#[test]
fn tampering_gives_the_implicit_rejection_secret() {
    for v in &VARIANTS {
        let s = session(v, b"tamper");
        let mut seen = vec![s.ss];
        for (part, at) in [
            ("c1", 100),
            ("c1", C1_LEN - 1),
            ("c2", C1_LEN + 3),
            ("salt", C1_LEN + C2_LEN),
            ("salt", CIPHERTEXT_LEN - 1),
        ] {
            let mut ct = s.ct.clone();
            ct[at] ^= 0x10;
            let got = decapsulated(v, &s.sk, &ct);
            assert_eq!(got, rejection(&s.sk, &ct), "{}: {part} byte {at}", v.name);
            assert!(
                !seen.contains(&got),
                "{}: {part} byte {at} repeated a secret",
                v.name
            );
            seen.push(got);
        }
        // And a valid ciphertext for another key pair under this one's
        // secret key.
        let other = session(v, b"tamper, another key");
        let got = decapsulated(v, &s.sk, &other.ct);
        assert_eq!(
            got,
            rejection(&s.sk, &other.ct),
            "{}: foreign ciphertext",
            v.name
        );
        assert_ne!(got, other.ss);
    }
}

/// Buffers of the wrong length are refused with `InvalidLength`, by every
/// slice entry point, for each argument, whether short, long or empty; and
/// nothing panics.
#[test]
fn wrong_lengths_are_errors_not_panics() {
    let mut r = rng(b"lengths");
    let lens = |n: usize| [0, 1, n - 1, n + 1];
    for v in &VARIANTS {
        let s = session(v, b"lengths");
        let pk = s.sk[32..32 + PUBLIC_KEY_LEN].to_vec();
        for n in lens(PUBLIC_KEY_LEN) {
            let mut pk_bad = vec![0u8; n];
            let mut sk = vec![0u8; SECRET_KEY_LEN];
            let e = (v.keygen)(&mut r, &mut pk_bad, &mut sk).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: keygen pk {n}",
                v.name
            );
            let mut ct = vec![0u8; CIPHERTEXT_LEN];
            let mut ss = [0u8; SHARED_SECRET_LEN];
            let e = (v.encaps)(&mut r, &pk_bad, &mut ct, &mut ss).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: encaps pk {n}",
                v.name
            );
        }
        for n in lens(SECRET_KEY_LEN) {
            let mut pk_out = vec![0u8; PUBLIC_KEY_LEN];
            let mut sk_bad = vec![0u8; n];
            let e = (v.keygen)(&mut r, &mut pk_out, &mut sk_bad).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: keygen sk {n}",
                v.name
            );
            let mut ss = [0u8; SHARED_SECRET_LEN];
            let e = (v.decaps)(&sk_bad, &s.ct, &mut ss).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: decaps sk {n}",
                v.name
            );
        }
        for n in lens(CIPHERTEXT_LEN) {
            let mut ct_bad = vec![0u8; n];
            let mut ss = [0u8; SHARED_SECRET_LEN];
            let e = (v.encaps)(&mut r, &pk, &mut ct_bad, &mut ss).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: encaps ct {n}",
                v.name
            );
            let e = (v.decaps)(&s.sk, &ct_bad, &mut ss).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: decaps ct {n}",
                v.name
            );
        }
        for n in lens(SHARED_SECRET_LEN) {
            let mut ct = vec![0u8; CIPHERTEXT_LEN];
            let mut ss_bad = vec![0u8; n];
            let e = (v.encaps)(&mut r, &pk, &mut ct, &mut ss_bad).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: encaps ss {n}",
                v.name
            );
            let e = (v.decaps)(&s.sk, &s.ct, &mut ss_bad).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: decaps ss {n}",
                v.name
            );
        }
    }
}

/// Every byte string of the right length is a key or ciphertext the
/// algorithm accepts: keys and ciphertexts of all-zero, all-ones and 0x5a
/// bytes run to an answer, not an error or a panic. The last makes every
/// entry of the secret key's `S^T` 0x5a5a, far outside the sampler's range,
/// which decapsulation must read as the 16-bit value it is rather than
/// assume small.
#[test]
fn arbitrary_bytes_of_the_right_length_are_accepted() {
    let mut r = rng(b"arbitrary");
    for v in &VARIANTS {
        for fill in [0x00u8, 0xff, 0x5a] {
            let pk = vec![fill; PUBLIC_KEY_LEN];
            let sk = vec![fill; SECRET_KEY_LEN];
            let mut ct = vec![fill; CIPHERTEXT_LEN];
            let mut ss = [0u8; SHARED_SECRET_LEN];
            (v.decaps)(&sk, &ct, &mut ss).unwrap();
            assert_eq!(ss, rejection(&sk, &ct), "{}: fill {fill:#x}", v.name);
            (v.encaps)(&mut r, &pk, &mut ct, &mut ss).unwrap();
        }
    }
}

/// The two variants are different algorithms: the same randomness gives
/// different keys, since only the generation of `A` differs and it does.
#[test]
fn the_variants_differ() {
    let randomness = [7u8; 112];
    let mut pk_s = vec![0u8; PUBLIC_KEY_LEN];
    let mut pk_a = vec![0u8; PUBLIC_KEY_LEN];
    let mut sk = vec![0u8; SECRET_KEY_LEN];
    FrodoKem1344Shake::keygen_deterministic(
        &randomness,
        (&mut pk_s[..]).try_into().unwrap(),
        (&mut sk[..]).try_into().unwrap(),
    )
    .unwrap();
    FrodoKem1344Aes::keygen_deterministic(
        &randomness,
        (&mut pk_a[..]).try_into().unwrap(),
        (&mut sk[..]).try_into().unwrap(),
    )
    .unwrap();
    // seedA is SHAKE256(z) in both, so the first 16 bytes agree and b differs.
    assert_eq!(pk_s[..16], pk_a[..16]);
    assert_ne!(pk_s[16..], pk_a[16..]);
}
