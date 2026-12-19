//! FrodoKEM's and eFrodoKEM's behaviour where the known-answer tests do not
//! reach: the KAT files hold only valid ciphertexts, so they never exercise
//! implicit rejection, and they never pass a buffer of the wrong length.
//! Each test here checks a rule of section 7.3, or of this crate's API,
//! rather than a value, for every parameter set and both generators of `A`.

#![cfg(not(ic_approved_only))]

use ic_core::ErrorKind;
use ic_frodokem::{
    EFrodoKem1344Aes, EFrodoKem1344Shake, EFrodoKem640Aes, EFrodoKem640Shake, EFrodoKem976Aes,
    EFrodoKem976Shake, FrodoKem1344Aes, FrodoKem1344Shake, FrodoKem640Aes, FrodoKem640Shake,
    FrodoKem976Aes, FrodoKem976Shake,
};

type Keygen = fn(&mut ic_drbg::Rng, &mut [u8], &mut [u8]) -> ic_core::Result<()>;
type Encaps = fn(&mut ic_drbg::Rng, &[u8], &mut [u8], &mut [u8]) -> ic_core::Result<()>;
type Decaps = fn(&[u8], &[u8], &mut [u8]) -> ic_core::Result<()>;

/// One variant's slice API, and what the tests need of its parameters,
/// from Tables 1 to 3 and 6 of draft-longa-cfrg-frodokem-04, written here
/// rather than read from the crate.
struct Variant {
    name: &'static str,
    keygen: Keygen,
    encaps: Encaps,
    decaps: Decaps,
    /// `n`.
    n: usize,
    /// `D`: entries are `D` bits packed.
    d: usize,
    /// `lensec / 8`, the shared secret's and `s`'s length.
    sec: usize,
    /// `lensalt / 8`.
    salt: usize,
    /// Whether the set hashes with SHAKE256 (SHAKE128 for n = 640).
    shake256: bool,
    pk: usize,
    sk: usize,
    ct: usize,
}

impl Variant {
    fn c1_len(&self) -> usize {
        self.d * 8 * self.n / 8
    }
    fn c2_len(&self) -> usize {
        self.d * 8
    }
}

macro_rules! variant {
    ($t:ident, n = $n:literal, d = $d:literal, sec = $sec:literal, salt = $salt:literal,
     shake256 = $s:literal, pk = $pk:literal, sk = $sk:literal, ct = $ct:literal) => {
        Variant {
            name: stringify!($t),
            keygen: $t::keygen_slices::<ic_drbg::Rng>,
            encaps: $t::encapsulate_slices::<ic_drbg::Rng>,
            decaps: $t::decapsulate_slices,
            n: $n,
            d: $d,
            sec: $sec,
            salt: $salt,
            shake256: $s,
            pk: $pk,
            sk: $sk,
            ct: $ct,
        }
    };
}

fn variants() -> [Variant; 12] {
    [
        variant!(
            FrodoKem640Shake,
            n = 640,
            d = 15,
            sec = 16,
            salt = 32,
            shake256 = false,
            pk = 9616,
            sk = 19888,
            ct = 9752
        ),
        variant!(
            FrodoKem640Aes,
            n = 640,
            d = 15,
            sec = 16,
            salt = 32,
            shake256 = false,
            pk = 9616,
            sk = 19888,
            ct = 9752
        ),
        variant!(
            FrodoKem976Shake,
            n = 976,
            d = 16,
            sec = 24,
            salt = 48,
            shake256 = true,
            pk = 15632,
            sk = 31296,
            ct = 15792
        ),
        variant!(
            FrodoKem976Aes,
            n = 976,
            d = 16,
            sec = 24,
            salt = 48,
            shake256 = true,
            pk = 15632,
            sk = 31296,
            ct = 15792
        ),
        variant!(
            FrodoKem1344Shake,
            n = 1344,
            d = 16,
            sec = 32,
            salt = 64,
            shake256 = true,
            pk = 21520,
            sk = 43088,
            ct = 21696
        ),
        variant!(
            FrodoKem1344Aes,
            n = 1344,
            d = 16,
            sec = 32,
            salt = 64,
            shake256 = true,
            pk = 21520,
            sk = 43088,
            ct = 21696
        ),
        variant!(
            EFrodoKem640Shake,
            n = 640,
            d = 15,
            sec = 16,
            salt = 0,
            shake256 = false,
            pk = 9616,
            sk = 19888,
            ct = 9720
        ),
        variant!(
            EFrodoKem640Aes,
            n = 640,
            d = 15,
            sec = 16,
            salt = 0,
            shake256 = false,
            pk = 9616,
            sk = 19888,
            ct = 9720
        ),
        variant!(
            EFrodoKem976Shake,
            n = 976,
            d = 16,
            sec = 24,
            salt = 0,
            shake256 = true,
            pk = 15632,
            sk = 31296,
            ct = 15744
        ),
        variant!(
            EFrodoKem976Aes,
            n = 976,
            d = 16,
            sec = 24,
            salt = 0,
            shake256 = true,
            pk = 15632,
            sk = 31296,
            ct = 15744
        ),
        variant!(
            EFrodoKem1344Shake,
            n = 1344,
            d = 16,
            sec = 32,
            salt = 0,
            shake256 = true,
            pk = 21520,
            sk = 43088,
            ct = 21632
        ),
        variant!(
            EFrodoKem1344Aes,
            n = 1344,
            d = 16,
            sec = 32,
            salt = 0,
            shake256 = true,
            pk = 21520,
            sk = 43088,
            ct = 21632
        ),
    ]
}

/// The sizes the types declare are Table 6's, and the crate-level constants
/// are FrodoKEM-1344's.
#[test]
fn the_declared_sizes_are_table_6() {
    for v in variants() {
        assert_eq!(v.c1_len() + v.c2_len() + v.salt, v.ct, "{}", v.name);
        assert_eq!(16 + v.c1_len(), v.pk, "{}", v.name);
        assert_eq!(2 * v.sec + v.pk + 2 * 8 * v.n, v.sk, "{}", v.name);
    }
    assert_eq!(FrodoKem640Shake::PUBLIC_KEY_LEN, 9616);
    assert_eq!(EFrodoKem976Aes::CIPHERTEXT_LEN, 15744);
    assert_eq!(FrodoKem976Shake::SHARED_SECRET_LEN, 24);
    assert_eq!(EFrodoKem1344Shake::ENCAPS_RANDOMNESS_LEN, 32);
    assert_eq!(ic_frodokem::CIPHERTEXT_LEN, FrodoKem1344Aes::CIPHERTEXT_LEN);
    assert_eq!(ic_frodokem::PUBLIC_KEY_LEN, 21520);
}

fn rng(label: &[u8]) -> ic_drbg::Rng {
    ic_drbg::Rng::from_entropy(&[0x42u8; 32], label).unwrap()
}

/// A fresh key pair, a ciphertext to it and its shared secret.
struct Session {
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

fn session(v: &Variant, label: &[u8]) -> Session {
    let mut r = rng(label);
    let mut pk = vec![0u8; v.pk];
    let mut sk = vec![0u8; v.sk];
    (v.keygen)(&mut r, &mut pk, &mut sk).unwrap();
    assert_eq!(
        &sk[v.sec..v.sec + v.pk],
        &pk[..],
        "the secret key carries pk"
    );
    let mut ct = vec![0u8; v.ct];
    let mut ss = vec![0u8; v.sec];
    (v.encaps)(&mut r, &pk, &mut ct, &mut ss).unwrap();
    let mut got = vec![0u8; v.sec];
    (v.decaps)(&sk, &ct, &mut got).unwrap();
    assert_eq!(got, ss, "{}: a valid ciphertext decapsulates", v.name);
    Session { sk, ct, ss }
}

/// The implicit-rejection secret of section 7.3, computed here from its
/// definition and nothing in the crate: `SHAKE(c1 || c2 || salt || s,
/// lensec)`, with `s` the first `lensec / 8` bytes of the secret key and
/// SHAKE the set's (Table 1).
fn rejection(v: &Variant, sk: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut input = ct.to_vec();
    input.extend_from_slice(&sk[..v.sec]);
    let mut out = vec![0u8; v.sec];
    if v.shake256 {
        ic_hash::Shake256::xof(&input, &mut out).unwrap();
    } else {
        ic_hash::Shake128::xof(&input, &mut out).unwrap();
    }
    out
}

fn decapsulated(v: &Variant, sk: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; v.sec];
    (v.decaps)(sk, ct, &mut out).unwrap();
    out
}

/// Columns `j` of `S` whose eight entries are all even. Adding 2^(D-1) to
/// entry `(k, j)` of `B'` adds `2^(D-1) * S[j, l]` to each `M[k, l]`, which
/// is 0 mod q = 2^D exactly when every `S[j, l]` is even: such a change
/// leaves the decoded message, and so the re-encryption, untouched, and only
/// the comparison can see it. About one column in 256 qualifies.
fn even_columns(v: &Variant, sk: &[u8]) -> Vec<usize> {
    let at = v.sec + v.pk;
    let st = &sk[at..at + 2 * 8 * v.n];
    (0..v.n)
        .filter(|&j| (0..8).all(|l| st[2 * (l * v.n + j)] & 1 == 0))
        .collect()
}

/// Byte and bit mask of bit `k` (0 the most significant) of packed entry
/// `e` of a matrix starting at byte `base`: the entry is bits `e D ..
/// (e + 1) D` of the string, most significant first, and string bit `t` is
/// bit `7 - t mod 8` of byte `t / 8` (sections 6.2 and 6.4).
fn entry_bit(v: &Variant, base: usize, e: usize, k: usize) -> (usize, u8) {
    let t = e * v.d + k;
    (base + t / 8, 0x80 >> (t % 8))
}

/// A ciphertext that differs from a valid one only in the most significant
/// bit of one entry is rejected. Saarinen (2020) found the designers'
/// `ct_verify` folding each 16-bit difference to its low byte's sign, so a
/// difference confined to some bits of an entry passed; such a ciphertext
/// must give the implicit-rejection secret, not the real one. For D = 15
/// the entries do not start on byte boundaries, and the bit is found by
/// [`entry_bit`].
///
/// Most such flips change the decoded message, and are then rejected
/// whatever the comparison does. The ones that test the comparison are in a
/// column of `B'` whose column of `S` is all even (see [`even_columns`]),
/// where the message decodes as before; the session is drawn until it has
/// one. A flip of an entry's lowest bit, which the error tolerance usually
/// absorbs, is tried too.
#[test]
fn a_difference_only_in_an_entrys_top_bit_is_rejected() {
    for v in &variants() {
        let mut label = 0u8;
        let (s, columns) = loop {
            let s = session(v, &[b't', b'o', b'p', label]);
            let columns = even_columns(v, &s.sk);
            if !columns.is_empty() {
                break (s, columns);
            }
            label += 1;
        };
        let (c1, c2) = (0, v.c1_len());
        let mut flips = vec![
            entry_bit(v, c1, 0, 0),
            entry_bit(v, c1, 8 * v.n - 1, 0),
            entry_bit(v, c2, 0, 0),
            entry_bit(v, c2, 63, 0),
            entry_bit(v, c2, 0, v.d - 1),
            entry_bit(v, c1, 5000 % (8 * v.n), v.d - 1),
        ];
        for (k, j) in [(0, columns[0]), (7, columns[columns.len() - 1])] {
            flips.push(entry_bit(v, c1, k * v.n + j, 0));
        }
        for (at, mask) in flips {
            let mut ct = s.ct.clone();
            ct[at] ^= mask;
            let got = decapsulated(v, &s.sk, &ct);
            assert_ne!(got, s.ss, "{}: byte {at} ^ {mask:#x} was accepted", v.name);
            assert_eq!(
                got,
                rejection(v, &s.sk, &ct),
                "{}: byte {at} ^ {mask:#x}",
                v.name
            );
        }
    }
}

/// Tampering with the salt, `c1` or `c2` each gives `SHAKE(c1 || c2 ||
/// salt || s)` over the tampered ciphertext, computed independently, and
/// that differs from the real secret and from one tampering to the next. The
/// salt enters `seedSE' || k'` (section 7.3), so changing it alone changes
/// the re-encryption and must be caught too; eFrodoKEM has none.
#[test]
fn tampering_gives_the_implicit_rejection_secret() {
    for v in &variants() {
        let s = session(v, b"tamper");
        let mut seen = vec![s.ss.clone()];
        let mut places = vec![("c1", 100), ("c1", v.c1_len() - 1), ("c2", v.c1_len() + 3)];
        if v.salt > 0 {
            places.push(("salt", v.c1_len() + v.c2_len()));
            places.push(("salt", v.ct - 1));
        }
        for (part, at) in places {
            let mut ct = s.ct.clone();
            ct[at] ^= 0x10;
            let got = decapsulated(v, &s.sk, &ct);
            assert_eq!(
                got,
                rejection(v, &s.sk, &ct),
                "{}: {part} byte {at}",
                v.name
            );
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
            rejection(v, &s.sk, &other.ct),
            "{}: foreign ciphertext",
            v.name
        );
        assert_ne!(got, other.ss);
    }
}

/// Buffers of the wrong length are refused with `InvalidLength`, by every
/// slice entry point, for each argument, whether short, long or empty; and
/// nothing panics. A buffer the right length for another set is refused
/// too.
#[test]
fn wrong_lengths_are_errors_not_panics() {
    let mut r = rng(b"lengths");
    let all = variants();
    for v in &all {
        let lens = |n: usize| {
            let mut l = vec![0, 1, n - 1, n + 1];
            // Another set's length for the same buffer.
            l.extend(all.iter().map(|o| match n {
                n if n == v.pk => o.pk,
                n if n == v.sk => o.sk,
                n if n == v.ct => o.ct,
                _ => o.sec,
            }));
            l.retain(|&x| x != n);
            l
        };
        let s = session(v, b"lengths");
        let pk = s.sk[v.sec..v.sec + v.pk].to_vec();
        for n in lens(v.pk) {
            let mut pk_bad = vec![0u8; n];
            let mut sk = vec![0u8; v.sk];
            let e = (v.keygen)(&mut r, &mut pk_bad, &mut sk).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: keygen pk {n}",
                v.name
            );
            let mut ct = vec![0u8; v.ct];
            let mut ss = vec![0u8; v.sec];
            let e = (v.encaps)(&mut r, &pk_bad, &mut ct, &mut ss).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: encaps pk {n}",
                v.name
            );
        }
        for n in lens(v.sk) {
            let mut pk_out = vec![0u8; v.pk];
            let mut sk_bad = vec![0u8; n];
            let e = (v.keygen)(&mut r, &mut pk_out, &mut sk_bad).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: keygen sk {n}",
                v.name
            );
            let mut ss = vec![0u8; v.sec];
            let e = (v.decaps)(&sk_bad, &s.ct, &mut ss).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::InvalidLength,
                "{}: decaps sk {n}",
                v.name
            );
        }
        for n in lens(v.ct) {
            let mut ct_bad = vec![0u8; n];
            let mut ss = vec![0u8; v.sec];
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
        for n in [0, 1, v.sec - 1, v.sec + 1, 16, 24, 32] {
            if n == v.sec {
                continue;
            }
            let mut ct = vec![0u8; v.ct];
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
/// assume small; all-ones makes every 15-bit entry of FrodoKEM-640's
/// ciphertext q - 1.
#[test]
fn arbitrary_bytes_of_the_right_length_are_accepted() {
    let mut r = rng(b"arbitrary");
    for v in &variants() {
        for fill in [0x00u8, 0xff, 0x5a] {
            let pk = vec![fill; v.pk];
            let sk = vec![fill; v.sk];
            let mut ct = vec![fill; v.ct];
            let mut ss = vec![0u8; v.sec];
            (v.decaps)(&sk, &ct, &mut ss).unwrap();
            assert_eq!(ss, rejection(v, &sk, &ct), "{}: fill {fill:#x}", v.name);
            (v.encaps)(&mut r, &pk, &mut ct, &mut ss).unwrap();
        }
    }
}

/// The AES and SHAKE variants of a set are different algorithms: the same
/// randomness gives different keys, since only the generation of `A`
/// differs and it does. FrodoKEM and eFrodoKEM of a size are different
/// algorithms too: the same `s || seedSE || z` cannot even be given to
/// both, since their `seedSE` lengths differ.
#[test]
fn the_variants_differ() {
    fn pair(shake: Keygen, aes: Keygen, v: &Variant) {
        let mut pk_s = vec![0u8; v.pk];
        let mut pk_a = vec![0u8; v.pk];
        let mut sk = vec![0u8; v.sk];
        (shake)(&mut rng(b"differ"), &mut pk_s, &mut sk).unwrap();
        (aes)(&mut rng(b"differ"), &mut pk_a, &mut sk).unwrap();
        // seedA is SHAKE(z) in both, so the first 16 bytes agree and b differs.
        assert_eq!(pk_s[..16], pk_a[..16], "{}", v.name);
        assert_ne!(pk_s[16..], pk_a[16..], "{}", v.name);
    }
    let all = variants();
    for pairs in all.chunks_exact(2) {
        pair(pairs[0].keygen, pairs[1].keygen, &pairs[0]);
    }
    assert_ne!(
        FrodoKem640Shake::KEYGEN_RANDOMNESS_LEN,
        EFrodoKem640Shake::KEYGEN_RANDOMNESS_LEN
    );
}
