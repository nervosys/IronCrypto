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

const MODP_GROUPS: [(&Group, u64, usize); 5] = [
    // (group, k of RFC 3526's formula, the exponent size of RFC 3526 section
    // 8's lower strength estimate)
    (&M2048, 124476, 220),
    (&M3072, 1690314, 260),
    (&M4096, 240904, 300),
    (&M6144, 929484, 340),
    (&M8192, 4743158, 380),
];

/// Every group, RFC 7919's then RFC 3526's.
fn all_groups() -> impl Iterator<Item = &'static Group> {
    GROUPS.iter().chain(MODP_GROUPS.iter()).map(|(g, _, _)| *g)
}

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

/// `floor(2^m * pi)` as little-endian limbs, by Machin's formula, `pi = 16
/// arctan(1/5) - 4 arctan(1/239)`, each arctangent summed from its series in
/// fixed point with 128 guard bits. Each term's floor loses under one unit
/// of the guard bits and there are under four thousand terms, scaled by at
/// most 16, so the integer part is exact unless the true value is within
/// 2^-100 of an integer, which the comparison with the RFC's own hex would
/// show. Shares nothing with `floor_two_pow_times_e` but the limb layout.
fn floor_two_pow_times_pi(m: usize) -> Vec<u64> {
    const GUARD: usize = 128;
    let limbs = (m + GUARD) / 64 + 2;
    fn div_small(v: &mut [u64], d: u64) {
        let mut rem = 0u128;
        for w in v.iter_mut().rev() {
            let cur = (rem << 64) | u128::from(*w);
            *w = (cur / u128::from(d)) as u64;
            rem = cur % u128::from(d);
        }
    }
    fn add(acc: &mut [u64], v: &[u64]) {
        let mut carry = false;
        for (a, &b) in acc.iter_mut().zip(v) {
            let (s, c1) = a.overflowing_add(b);
            let (s, c2) = s.overflowing_add(u64::from(carry));
            *a = s;
            carry = c1 | c2;
        }
        assert!(!carry);
    }
    fn sub(acc: &mut [u64], v: &[u64]) {
        let mut borrow = false;
        for (a, &b) in acc.iter_mut().zip(v) {
            let (s, b1) = a.overflowing_sub(b);
            let (s, b2) = s.overflowing_sub(u64::from(borrow));
            *a = s;
            borrow = b1 | b2;
        }
        assert!(!borrow);
    }
    fn mul_small(v: &mut [u64], f: u64) {
        let mut carry = 0u128;
        for w in v.iter_mut() {
            let cur = u128::from(*w) * u128::from(f) + carry;
            *w = cur as u64;
            carry = cur >> 64;
        }
        assert_eq!(carry, 0);
    }
    // arctan(1/x) * 2^(m + GUARD): the positive and the negative terms summed
    // apart, so that every intermediate is non-negative.
    let arctan_inv = |x: u64| -> Vec<u64> {
        let mut term = vec![0u64; limbs];
        let bit = m + GUARD;
        term[bit / 64] = 1 << (bit % 64);
        div_small(&mut term, x);
        let (mut plus, mut minus) = (term.clone(), vec![0u64; limbs]);
        let mut n = 1u64;
        while term.iter().any(|&w| w != 0) {
            div_small(&mut term, x * x);
            let mut t = term.clone();
            div_small(&mut t, 2 * n + 1);
            if n % 2 == 1 {
                add(&mut minus, &t);
            } else {
                add(&mut plus, &t);
            }
            n += 1;
        }
        sub(&mut plus, &minus);
        plus
    };
    let mut pi = arctan_inv(5);
    mul_small(&mut pi, 16);
    let mut b = arctan_inv(239);
    mul_small(&mut b, 4);
    sub(&mut pi, &b);
    pi[GUARD / 64..].to_vec()
}

/// RFC 7919 appendix A: `p = 2^b - 2^(b-64) + {[2^(b-130) e] + X} 2^64 - 1`.
fn p_from_the_formula(bits: usize, x: u64) -> Vec<u8> {
    p_from_the_floor(bits, floor_two_pow_times_e(bits - 130), x)
}

/// RFC 3526 sections 2 to 7: `p = 2^n - 2^(n-64) - 1 + 2^64 * {[2^(n-130)
/// pi] + k}`, RFC 7919's shape with `pi` for `e`.
fn p_from_the_rfc3526_formula(bits: usize, k: u64) -> Vec<u8> {
    p_from_the_floor(bits, floor_two_pow_times_pi(bits - 130), k)
}

/// `2^b - 2^(b-64) + (floor + x) 2^64 - 1`, big-endian.
fn p_from_the_floor(bits: usize, floor: Vec<u64>, x: u64) -> Vec<u8> {
    let limbs = bits / 64;
    let mut inner = floor;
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

/// Every RFC 3526 prime is re-derived from the formula printed above it in
/// the RFC, with `pi` computed here by Machin's formula and `k` taken from the
/// RFC, and each must equal what is stored, which was extracted from the RFC's
/// hex. `scripts/gen_modp_vectors.py` does the same in Python, with Python's
/// integers, and checks that `p` and `q` are prime.
#[test]
fn modp_primes_match_the_rfc_formula() {
    for (group, k, _) in MODP_GROUPS {
        let stored = prime_of(group);
        assert_eq!(stored.len() * 8, group.bits);
        assert_eq!(
            p_from_the_rfc3526_formula(group.bits, k),
            stored,
            "{}",
            group.id
        );
        // The shape `wide_pow` and `in_range` rely on: high and low 64 bits
        // set.
        assert!(stored[..8].iter().all(|b| *b == 0xff), "{}", group.id);
        assert!(stored[stored.len() - 8..].iter().all(|b| *b == 0xff));
        assert_eq!(stored[stored.len() - 1] & 7, 7);
    }
    // NIST's copy of MODP-2048's p and q, in its ACVP key-verification
    // samples, agrees as well.
    let json = acvp_safeprimes();
    let ver = json.get("keyVer").unwrap();
    let field = |k: &str| hex(ver.get(k).and_then(|v| v.as_str()).unwrap());
    assert_eq!(field("p"), prime_of(&M2048));
    assert_eq!(field("q"), q_of(&M2048));
    assert_eq!(field("g"), [2u8]);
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
    // The MODP groups: at least the exponent size of RFC 3526's lower
    // estimate, and at least twice SP 800-56A Rev. 3 appendix D's strength
    // (112, 128, 152, 176 and 200 bits), the same rule as the ffdhe groups.
    for ((group, _, rfc_min), strength) in MODP_GROUPS.iter().zip([112, 128, 152, 176, 200]) {
        assert!(group.private_len * 8 >= *rfc_min, "{}", group.id);
        assert!(group.private_len * 8 >= 2 * strength, "{}", group.id);
    }
    assert_eq!(Modp2048::PRIVATE_KEY_LEN, 32);
    assert_eq!(Modp8192::PRIVATE_KEY_LEN, 64);
    assert_eq!(Modp2048::PUBLIC_KEY_LEN, 256);
    assert_eq!(Modp6144::SHARED_SECRET_LEN, 768);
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
    for group in all_groups() {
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

fn acvp_safeprimes() -> ic_json::Json {
    ic_json::parse(include_str!(
        "../../tests/data/modp2048-acvp-safeprimes.json"
    ))
    .unwrap()
}

/// NIST's ACVP `safePrimes` samples for MODP-2048: the three key-generation
/// cases, each public key from its private key; and the ten key-verification
/// cases, where a pair passes only if the public key is valid (in range and
/// `y^q = 1`) and is `2^x`. Cases 16 and 20 fail the subgroup check, so
/// `validate_public_key` must refuse them; case 19 is a member of the
/// subgroup that is not `2^x`.
#[test]
fn acvp_modp2048_safeprimes_cases() {
    let json = acvp_safeprimes();
    let cases = |part: &str| {
        json.get(part)
            .and_then(|p| p.get("tests"))
            .and_then(|t| t.as_array())
            .unwrap()
            .to_vec()
    };
    let field = |case: &ic_json::Json, k: &str| hex(case.get(k).and_then(|v| v.as_str()).unwrap());
    let keygen = cases("keyGen");
    assert_eq!(keygen.len(), 3);
    for case in &keygen {
        let mut got = [0u8; 256];
        Modp2048::public_key(&field(case, "x"), &mut got).unwrap();
        assert_eq!(&got[..], &field(case, "y")[..]);
        Modp2048::validate_public_key(&got).unwrap();
    }
    let ver = cases("keyVer");
    assert_eq!(ver.len(), 10);
    let mut refused_by_validation = 0;
    for case in &ver {
        let id = case.get("tcId").and_then(|v| v.as_i64()).unwrap();
        let want = case.get("testPassed").and_then(|v| v.as_bool()).unwrap();
        let (x, y) = (field(case, "x"), field(case, "y"));
        let valid = Modp2048::validate_public_key(&y).is_ok();
        let mut got = [0u8; 256];
        Modp2048::public_key(&x, &mut got).unwrap();
        let pair = got[..] == y[..];
        assert_eq!(valid && pair, want, "keyVer case {id}");
        if !valid {
            refused_by_validation += 1;
            // And `agree` refuses it as a peer key, writing nothing.
            let mut z = [0u8; 256];
            assert!(Modp2048::agree(&first_x(&keygen), &y, &mut z).is_err());
            assert_eq!(z, [0u8; 256]);
        }
    }
    // Cases 16 and 20.
    assert_eq!(refused_by_validation, 2);
}

/// The first key-generation case's private key.
fn first_x(keygen: &[ic_json::Json]) -> Vec<u8> {
    hex(keygen[0].get("x").and_then(|v| v.as_str()).unwrap())
}

/// The MODP groups against values CPython's own `pow` computed
/// (`scripts/gen_modp_vectors.py`; a cross-check, not a published vector):
/// two public keys, the shared secret from both sides, and for each
/// candidate public value whether it is accepted, which is CPython's verdict
/// on `2 <= y <= p - 2` and `y^q = 1`. Every group has two members and at
/// least three non-members among the candidates.
#[test]
fn modp_groups_match_an_independent_python_reference() {
    let text = include_str!("../../tests/data/modp-python-crosscheck.json");
    let json = ic_json::parse(text).unwrap();
    let groups = json.get("groups").and_then(|g| g.as_array()).unwrap();
    assert_eq!(groups.len(), 5);
    macro_rules! check {
        ($scheme:ty, $group:expr, $entry:expr) => {{
            let entry = $entry;
            let field = |k: &str| hex(entry.get(k).and_then(|v| v.as_str()).unwrap());
            assert_eq!(
                entry.get("group").and_then(|v| v.as_str()).unwrap(),
                $group.id
            );
            let k = $group.size();
            let (xa, xb, ya, yb, z) = (
                field("xA"),
                field("xB"),
                field("yA"),
                field("yB"),
                field("z"),
            );
            assert_eq!(xa.len(), <$scheme>::PRIVATE_KEY_LEN);
            let mut got = vec![0u8; k];
            <$scheme>::public_key(&xa, &mut got).unwrap();
            assert_eq!(got, ya, "{} yA", $group.id);
            <$scheme>::public_key(&xb, &mut got).unwrap();
            assert_eq!(got, yb, "{} yB", $group.id);
            <$scheme>::agree(&xa, &yb, &mut got).unwrap();
            assert_eq!(got, z, "{} z, A's side", $group.id);
            <$scheme>::agree(&xb, &ya, &mut got).unwrap();
            assert_eq!(got, z, "{} z, B's side", $group.id);
            let candidates = entry.get("candidates").and_then(|c| c.as_array()).unwrap();
            let (mut members, mut others) = (0, 0);
            for c in candidates {
                let y = hex(c.get("y").and_then(|v| v.as_str()).unwrap());
                let valid = c.get("valid").and_then(|v| v.as_bool()).unwrap();
                assert_eq!(
                    <$scheme>::validate_public_key(&y).is_ok(),
                    valid,
                    "{}: verdict on a candidate",
                    $group.id
                );
                if valid {
                    members += 1;
                } else {
                    others += 1;
                }
            }
            assert!(members >= 2 && others >= 3, "{}", $group.id);
        }};
    }
    check!(Modp2048, M2048, &groups[0]);
    check!(Modp3072, M3072, &groups[1]);
    check!(Modp4096, M4096, &groups[2]);
    check!(Modp6144, M6144, &groups[3]);
    check!(Modp8192, M8192, &groups[4]);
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
    for group in all_groups() {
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
    at!(M2048, 32);
    at!(M4096, 64);
}

macro_rules! each_group {
    ($body:ident) => {
        $body::<Ffdhe2048>(&G2048);
        $body::<Ffdhe3072>(&G3072);
        $body::<Ffdhe4096>(&G4096);
        $body::<Ffdhe6144>(&G6144);
        $body::<Ffdhe8192>(&G8192);
        $body::<Modp2048>(&M2048);
        $body::<Modp3072>(&M3072);
        $body::<Modp4096>(&M4096);
        $body::<Modp6144>(&M6144);
        $body::<Modp8192>(&M8192);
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
    Modp2048::self_test().unwrap();
    Modp3072::self_test().unwrap();
    Modp4096::self_test().unwrap();
    Modp6144::self_test().unwrap();
    Modp8192::self_test().unwrap();
}
