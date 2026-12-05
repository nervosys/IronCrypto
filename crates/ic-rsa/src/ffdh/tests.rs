use super::*;
use std::{format, vec, vec::Vec};

const GROUPS: [(&Group, u64, usize); 5] = [
    // (group, X of RFC 7919's formula, RFC 7919's minimum exponent bits)
    (&G2048, 560316, 225),
    (&G3072, 2625351, 275),
    (&G4096, 5736041, 325),
    (&G6144, 15705020, 375),
    (&G8192, 10965728, 400),
];

fn rng(label: &[u8]) -> ic_drbg::Rng {
    ic_drbg::Rng::from_entropy(&[0x77u8; 32], label).unwrap()
}

fn prime_of(group: &Group) -> Vec<u8> {
    let mut buf = [0u8; MAX_P_BYTES];
    group.prime(&mut buf).unwrap().to_vec()
}

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).unwrap();
    out
}

/// `q = (p - 1) / 2`, big-endian.
fn q_of(group: &Group) -> Vec<u8> {
    let mut q = prime_of(group);
    let mut carry = 0u8;
    for b in q.iter_mut() {
        let next = *b & 1;
        *b = (*b >> 1) | (carry << 7);
        carry = next;
    }
    q
}

/// `floor(2^m * e)` as little-endian limbs: the sum of `floor(2^(m + guard) /
/// k!)` over k, each term by one small division of the last, then shifted down
/// by the guard. Each floor loses under one unit of the guard bits and there
/// are under a thousand terms, so 128 guard bits leave the integer part exact
/// unless the true value is within 2^-100 of an integer, which the comparison
/// with the RFC's own hex would show.
fn floor_two_pow_times_e(m: usize) -> Vec<u64> {
    const GUARD: usize = 128;
    let limbs = (m + GUARD) / 64 + 2;
    let mut term = vec![0u64; limbs];
    let bit = m + GUARD;
    term[bit / 64] = 1 << (bit % 64);
    let mut sum = vec![0u64; limbs];
    let mut k = 0u64;
    while term.iter().any(|&w| w != 0) {
        let mut carry = false;
        for (s, &t) in sum.iter_mut().zip(&term) {
            let (v, c1) = s.overflowing_add(t);
            let (v, c2) = v.overflowing_add(u64::from(carry));
            *s = v;
            carry = c1 | c2;
        }
        k += 1;
        let mut rem = 0u128;
        for t in term.iter_mut().rev() {
            let cur = (rem << 64) | u128::from(*t);
            *t = (cur / u128::from(k)) as u64;
            rem = cur % u128::from(k);
        }
    }
    sum[GUARD / 64..].to_vec()
}

/// RFC 7919 appendix A: `p = 2^b - 2^(b-64) + {[2^(b-130) e] + X} 2^64 - 1`.
fn p_from_the_formula(bits: usize, x: u64) -> Vec<u8> {
    let limbs = bits / 64;
    let mut inner = floor_two_pow_times_e(bits - 130);
    inner.resize(limbs, 0);
    let mut carry = x;
    for w in inner.iter_mut() {
        let (v, c) = w.overflowing_add(carry);
        *w = v;
        carry = u64::from(c);
        if carry == 0 {
            break;
        }
    }
    // p = inner * 2^64 + (2^b - 2^(b-64)) - 1, little-endian limbs.
    assert_eq!(inner[limbs - 1], 0, "inner value reached the top limb");
    let mut p = vec![0u64; limbs];
    p[1..limbs].copy_from_slice(&inner[..limbs - 1]);
    p[limbs - 1] = u64::MAX;
    for w in p.iter_mut() {
        let (v, b) = w.overflowing_sub(1);
        *w = v;
        if !b {
            break;
        }
    }
    p.iter().rev().flat_map(|w| w.to_be_bytes()).collect()
}

/// Every prime is re-derived from the formula in RFC 7919 appendix A, with
/// `e` computed here as the sum of 1/k!, and each must equal what is stored,
/// which was copied from the RFC's text. The two agreeing means neither a
/// transcription slip nor a wrong formula went unnoticed.
#[test]
fn primes_match_the_rfc_formula() {
    for (group, x, _) in GROUPS {
        let stored = prime_of(group);
        assert_eq!(stored.len() * 8, group.bits);
        assert_eq!(p_from_the_formula(group.bits, x), stored, "{}", group.id);
        // The shape RFC 7919 section 2 states: high and low 64 bits set.
        assert!(stored[..8].iter().all(|b| *b == 0xff), "{}", group.id);
        assert!(stored[stored.len() - 8..].iter().all(|b| *b == 0xff));
        // p = 7 mod 8, so 2 is a residue and generates the subgroup of order q.
        assert_eq!(stored[stored.len() - 1] & 7, 7);
    }
}

/// The private-key lengths here clear RFC 7919 section 5.2's minimums, and
/// SP 800-56A's own lower bound of twice the security strength (224 to 400).
#[test]
fn private_keys_are_longer_than_the_rfc_minimum() {
    for (group, _, min_bits) in GROUPS {
        assert!(group.private_len * 8 > min_bits, "{}", group.id);
    }
    assert_eq!(Ffdhe2048::PRIVATE_KEY_LEN, 32);
    assert_eq!(Ffdhe8192::PRIVATE_KEY_LEN, 64);
    assert_eq!(Ffdhe6144::PUBLIC_KEY_LEN, 768);
}

fn num(k: usize, v: u8) -> Vec<u8> {
    let mut b = vec![0u8; k];
    b[k - 1] = v;
    b
}

/// 2 has order q in every group, so `2^q = 1`: a check of the exponentiation
/// by a full-size exponent that is independent of any other code, at each
/// width, including the two that take the wide path.
#[test]
fn two_to_the_q_is_one() {
    for (group, _, _) in GROUPS {
        let k = group.size();
        let mut r = vec![0u8; k];
        pow(group, &num(k, 2), &q_of(group), &mut r).unwrap();
        assert_eq!(r, num(k, 1), "2^q mod {}", group.id);
    }
}

/// NIST's five ACVP sample cases for ffdhe2048.
#[test]
fn acvp_ffdhe2048_cases() {
    let text = include_str!("../../tests/data/ffdhe2048-acvp-kas-ffc-ssc-aft.json");
    let json = ic_json::parse(text).unwrap();
    let cases = json.get("tests").and_then(|t| t.as_array()).unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        let field = |k: &str| hex(case.get(k).and_then(|v| v.as_str()).unwrap());
        let (x, y_iut, y_server, z) = (
            field("ephemeralPrivateIut"),
            field("ephemeralPublicIut"),
            field("ephemeralPublicServer"),
            field("z"),
        );
        let mut got = [0u8; 256];
        Ffdhe2048::public_key(&x, &mut got).unwrap();
        assert_eq!(&got[..], &y_iut[..]);
        Ffdhe2048::agree(&x, &y_server, &mut got).unwrap();
        assert_eq!(&got[..], &z[..]);
        // The other side of the same exchange.
        let x_server = field("ephemeralPrivateServer");
        Ffdhe2048::agree(&x_server, &y_iut, &mut got).unwrap();
        assert_eq!(&got[..], &z[..]);
    }
}

/// An independent reference: shift-and-add modular multiplication on
/// little-endian `u64` vectors, one bit at a time, and square-and-multiply on
/// a 64-bit public exponent. Slow, and shares nothing with `cios`.
fn naive_modexp(base: &[u8], exp: u64, p: &[u8]) -> Vec<u8> {
    fn to_limbs(b: &[u8]) -> Vec<u64> {
        b.rchunks(8)
            .map(|c| {
                let mut w = [0u8; 8];
                w[8 - c.len()..].copy_from_slice(c);
                u64::from_be_bytes(w)
            })
            .collect()
    }
    fn ge(a: &[u64], b: &[u64]) -> bool {
        for i in (0..a.len()).rev() {
            if a[i] != b[i] {
                return a[i] > b[i];
            }
        }
        true
    }
    fn sub(a: &mut [u64], b: &[u64]) {
        let mut borrow = false;
        for (x, &y) in a.iter_mut().zip(b) {
            let (v, b1) = x.overflowing_sub(y);
            let (v, b2) = v.overflowing_sub(u64::from(borrow));
            *x = v;
            borrow = b1 | b2;
        }
    }
    // a + b mod p, for a, b < p.
    fn add_mod(a: &[u64], b: &[u64], p: &[u64]) -> Vec<u64> {
        let mut out = a.to_vec();
        let mut carry = false;
        for (x, &y) in out.iter_mut().zip(b) {
            let (v, c1) = x.overflowing_add(y);
            let (v, c2) = v.overflowing_add(u64::from(carry));
            *x = v;
            carry = c1 | c2;
        }
        if carry || ge(&out, p) {
            sub(&mut out, p);
        }
        out
    }
    fn mul_mod(a: &[u64], b: &[u64], p: &[u64]) -> Vec<u64> {
        let mut acc = vec![0u64; p.len()];
        for i in (0..64 * b.len()).rev() {
            acc = add_mod(&acc, &acc, p);
            if (b[i / 64] >> (i % 64)) & 1 == 1 {
                acc = add_mod(&acc, a, p);
            }
        }
        acc
    }
    let p = to_limbs(p);
    let base = to_limbs(base);
    let mut acc = vec![0u64; p.len()];
    acc[0] = 1;
    for i in (0..64).rev() {
        acc = mul_mod(&acc, &acc, &p);
        if (exp >> i) & 1 == 1 {
            acc = mul_mod(&acc, &base, &p);
        }
    }
    acc.iter().rev().flat_map(|w| w.to_be_bytes()).collect()
}

/// The exponentiation against the naive reference at every width, so the wide
/// path (6144 and 8192) and `Modulus::pow` (the rest) are each held to it.
#[test]
fn the_exponentiation_matches_an_independent_reference() {
    let mut rng = rng(b"ref");
    for (group, _, _) in GROUPS {
        let k = group.size();
        // A base below p: random bytes with the top byte below 0xff.
        let mut base = vec![0u8; k];
        rng.fill(&mut base).unwrap();
        base[0] = 0x7f;
        let exp: u64 = 0x9e37_79b9_7f4a_7c15;
        let want = naive_modexp(&base, exp, &prime_of(group));
        let mut got = vec![0u8; k];
        pow(group, &base, &exp.to_be_bytes(), &mut got).unwrap();
        assert_eq!(got, want, "{}", group.id);
    }
}

/// The wide routine and `Modulus::pow` agree on a long random exponent, at
/// the widths where both can run.
#[test]
fn the_wide_path_agrees_with_modulus_pow() {
    let mut rng = rng(b"agree");
    macro_rules! at {
        ($group:expr, $l:literal) => {
            let k = $group.size();
            let mut base = vec![0u8; k];
            rng.fill(&mut base).unwrap();
            base[0] = 0x7f;
            let mut exp = [0u8; 40];
            rng.fill(&mut exp).unwrap();
            let p = to_limbs::<$l>(&prime_of(&$group));
            let wide = wide_pow::<$l>(&p, &to_limbs::<$l>(&base), &exp);
            let mut want = vec![0u8; k];
            pow(&$group, &base, &exp, &mut want).unwrap();
            let mut got = vec![0u8; k];
            from_limbs(&wide, &mut got);
            assert_eq!(got, want, "{}", $group.id);
        };
    }
    at!(G2048, 32);
    at!(G3072, 48);
    at!(G4096, 64);
}

macro_rules! each_group {
    ($body:ident) => {
        $body::<Ffdhe2048>(&G2048);
        $body::<Ffdhe3072>(&G3072);
        $body::<Ffdhe4096>(&G4096);
        $body::<Ffdhe6144>(&G6144);
        $body::<Ffdhe8192>(&G8192);
    };
}

fn symmetric<K: KeyAgreement>(group: &Group) {
    let mut rng = rng(group.id.as_bytes());
    let (mut a, mut b) = (vec![0u8; K::PRIVATE_KEY_LEN], vec![0u8; K::PRIVATE_KEY_LEN]);
    rng.fill(&mut a).unwrap();
    rng.fill(&mut b).unwrap();
    a[0] |= 0x80;
    b[0] |= 0x80;
    let k = K::PUBLIC_KEY_LEN;
    let (mut ya, mut yb) = (vec![0u8; k], vec![0u8; k]);
    K::public_key(&a, &mut ya).unwrap();
    K::public_key(&b, &mut yb).unwrap();
    let (mut zab, mut zba) = (vec![0u8; k], vec![0u8; k]);
    K::agree(&a, &yb, &mut zab).unwrap();
    K::agree(&b, &ya, &mut zba).unwrap();
    assert_eq!(zab, zba, "{}", group.id);
    assert_ne!(zab, ya);
    assert_eq!(k, group.size());
}

#[test]
fn agreement_is_symmetric_in_every_group() {
    each_group!(symmetric);
}

fn refuses_bad_peer_keys<K: KeyAgreement>(group: &Group) {
    let k = group.size();
    let p = prime_of(group);
    let q = q_of(group);
    let mut x = vec![0u8; K::PRIVATE_KEY_LEN];
    x[0] = 0x81;
    let mut out = vec![0u8; k];
    let mut try_peer = |name: &str, y: &[u8]| {
        let r = K::agree(&x, y, &mut out);
        assert!(r.is_err(), "{}: {name} was accepted", group.id);
        assert!(
            out.iter().all(|b| *b == 0),
            "{}: {name}: secret written",
            group.id
        );
    };
    try_peer("0", &num(k, 0));
    try_peer("1", &num(k, 1));
    let mut minus_one = p.clone();
    minus_one[k - 1] = 0xfe;
    try_peer("p - 1", &minus_one);
    try_peer("p", &p);
    try_peer("2^b - 1", &vec![0xffu8; k]);
    try_peer("wrong length", &num(k, 2)[1..]);
    try_peer("empty", &[]);
    // p - 2 is in range but is -(2), so outside the subgroup of squares.
    let mut minus_two = p.clone();
    minus_two[k - 1] = 0xfd;
    try_peer("p - 2", &minus_two);
    // The least small y with y^q != 1, a non-residue: in range, not in the
    // subgroup.
    let mut found = false;
    for v in 3u8..40 {
        let y = num(k, v);
        let mut r = vec![0u8; k];
        pow(group, &y, &q, &mut r).unwrap();
        if r != num(k, 1) {
            try_peer(&format!("{v}, outside the subgroup"), &y);
            found = true;
            break;
        }
    }
    assert!(found, "no small non-residue found");
    // 2 is the generator and 4 a square: both in the subgroup, both fine.
    let mut z = vec![0u8; k];
    K::agree(&x, &num(k, 2), &mut z).unwrap();
    K::agree(&x, &num(k, 4), &mut z).unwrap();
}

#[test]
fn peer_keys_are_refused_at_every_boundary() {
    each_group!(refuses_bad_peer_keys);
}

fn refuses_bad_private_keys<K: KeyAgreement>(group: &Group) {
    let k = group.size();
    let p = prime_of(group);
    let mut y = vec![0u8; k];
    K::public_key(&[0x91u8; 32], &mut y).unwrap();
    let mut out = vec![0u8; k];
    let mut minus_one = p.clone();
    minus_one[k - 1] = 0xfe;
    for (name, x) in [
        ("0", vec![0u8]),
        ("1", vec![1u8]),
        ("empty", vec![]),
        ("p - 1", minus_one),
        ("p", p.clone()),
        ("longer than p", vec![0x80u8; k + 1]),
    ] {
        assert!(K::agree(&x, &y, &mut out).is_err(), "{}: {name}", group.id);
        assert!(K::public_key(&x, &mut out).is_err(), "{}: {name}", group.id);
    }
    // x = q puts the shared secret at 1, which is refused.
    assert!(
        K::agree(&q_of(group), &y, &mut out).is_err(),
        "{}: x = q",
        group.id
    );
    // 2 is the smallest accepted, p - 2 the largest.
    K::agree(&[2u8], &y, &mut out).unwrap();
    let mut top = p.clone();
    top[k - 1] = 0xfd;
    K::agree(&top, &y, &mut out).unwrap();
    // Output buffer of the wrong size.
    assert!(K::agree(&[2u8], &y, &mut out[1..]).is_err());
}

#[test]
fn private_keys_are_refused_outside_the_range() {
    each_group!(refuses_bad_private_keys);
}

#[test]
fn generated_keys_have_the_stated_shape() {
    let mut rng = rng(b"gen");
    let (mut sk, mut pk) = ([0u8; 32], [0u8; 256]);
    Ffdhe2048::generate_key_pair(&mut rng, &mut sk, &mut pk).unwrap();
    assert!(sk[0] & 0x80 != 0);
    Ffdhe2048::validate_public_key(&pk).unwrap();
    let mut short = [0u8; 31];
    assert!(Ffdhe2048::generate_key_pair(&mut rng, &mut short, &mut pk).is_err());
    let mut untouched = [0u8; 32];
    assert!(Ffdhe2048::generate_key_pair(&mut rng, &mut untouched, &mut pk[..255]).is_err());
    assert_eq!(untouched, [0u8; 32]);
    assert!(generate_private_key(&mut rng, &mut [0u8; 15]).is_err());
}

#[test]
fn every_self_test_passes() {
    Ffdhe2048::self_test().unwrap();
    Ffdhe3072::self_test().unwrap();
    Ffdhe4096::self_test().unwrap();
    Ffdhe6144::self_test().unwrap();
    Ffdhe8192::self_test().unwrap();
}
