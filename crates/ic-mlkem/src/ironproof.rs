//! Test-only support for IronProof's Lean proof about FIPS 203's NTT.
//!
//! IronProof proves in Lean that its own transcriptions of FIPS 203's `NTT`,
//! `NTT^-1` and `MultiplyNTTs` (Algorithms 9, 10, 11 and 12) compose to
//! negacyclic multiplication modulo `X^256 + 1` and `q`. This module writes,
//! and holds the code to, a reference file for those transcriptions, and pins
//! the AVX2 driver whose call order IronProof's composition reads. Neither is
//! a proof.
//!
//! # A pin on the AVX2 driver
//!
//! IronProof proves the compiled AVX2 blocks `ntt_top`, `ntt_bottom`,
//! `inv_ntt_bottom` and `inv_ntt_top` of `crate::avx2_kernels` as separate
//! targets, at IronCrypto 234cd73. To compose them into a statement about the
//! whole transform it needs the order in which `crate::avx2::ntt` and
//! `crate::avx2::inv_ntt` call them, and with what pointers. A change to
//! either body leaves the block proofs standing and the composition
//! describing code that no longer exists, so a test here fails on any change
//! to them.
//!
//! # The reference file
//!
//! `testvectors/mlkem-ntt-reference.json` holds 64 cases of the three
//! functions computed by the portable code in [`crate::poly`], converted to
//! FIPS 203's conventions: plain residues in `[0, q)`, `q = 3329`,
//! `zeta = 17`, no Montgomery factor, `NTT^-1` including its
//! `128^-1 = 3303`, and the `NTT` output in FIPS 203's order, the pair
//! `(2i, 2i + 1)` being the residue modulo `X^2 - zeta^(2 BitRev7(i) + 1)`.
//! It is a self-consistency reference from this implementation, not an
//! external vector.
//!
//! The portable code is what the ACVP ML-KEM vectors
//! (`crates/ironcrypto/tests/vectors.rs`, `ml_kem_*_vectors_from_file`)
//! exercise on every CPU without AVX2, and they pass with AVX2 detection
//! forced off. The AVX2 forms are tested to produce its integers exactly
//! (`poly`'s `the_avx2_arithmetic_matches_the_portable_arithmetic_exactly`).
//!
//! The portable code's conventions, and the conversion each output takes:
//!
//! - `Poly::ntt_portable` is FIPS 203 Algorithm 9's loop, multiplying by
//!   `ZETAS[k] = 17^BitRev7(k) * 2^16 mod q` through a Montgomery reduction,
//!   which divides by `2^16`: each product is `zeta * x`, so the output is
//!   `NTT(w)` congruent mod `q`, with no Montgomery factor, in FIPS 203's
//!   order. It ends with a Barrett reduction into `[-1665, 1665]`.
//!   Conversion: into `[0, q)`.
//! - `Poly::inv_ntt_portable` is Algorithm 10's loop with the same table,
//!   Barrett-reducing each sum, and ends with a Montgomery multiplication by
//!   `1441 = 2^25 mod q`, which is `2^16 * 2^16 * 128^-1` mod `q`: it computes
//!   `2^16 * NTT^-1(w)`, the `128^-1` included and one Montgomery factor extra
//!   (the reference implementation's `invntt`), in `(-q, q)`. Conversion: one
//!   Montgomery reduction (`Poly::from_mont`, `* 2^-16`), then into `[0, q)`.
//! - `Poly::basemul_add_portable` into zero, the form the scheme calls, is
//!   Algorithm 12 per pair with every product a Montgomery reduction, the
//!   `a1 b1 gamma` term reduced twice against `ZETAS[64 + i]` in Montgomery
//!   form, `+` for the pair `2i` and `-` for `2i + 1`: it computes
//!   `2^-16 * MultiplyNTTs(a, b)`, in `(-2q, 2q)`. Conversion: multiply by
//!   `2^16 mod q = 2285`, then into `[0, q)`.
//!
//! The tests below check each conversion against something that does not go
//! through the transform code or its table: `NTT` against `w` reduced modulo
//! each `X^2 - 17^(2 BitRev7(i) + 1)` directly; `NTT^-1` as `NTT`'s inverse
//! both ways round; `MultiplyNTTs` against Algorithm 12's products taken in
//! `i64` with each `gamma` computed by exponentiation; and the composition
//! against schoolbook negacyclic multiplication.

mod reference {
    use crate::poly::{Poly, N, Q};
    use ic_core::traits::internal::Xof;
    use ic_hash::{Shake128, XofReader};
    use std::{format, string::String, vec::Vec};

    /// The cases' seed: SHAKE128 of exactly these bytes.
    const SEED: &[u8] = b"IronCrypto ML-KEM NTT reference for IronProof, v1";

    /// Cases in the file.
    const CASES: usize = 64;

    /// Where the file lives, from this crate's manifest directory.
    const FILE: &str = "../../testvectors/mlkem-ntt-reference.json";

    /// FIPS 203's `zeta`, a primitive 256th root of unity mod `q`.
    const ZETA: u64 = 17;

    /// `2^16 mod q`: the Montgomery factor the portable product divides by.
    const MONT: i64 = 2285;

    /// One case: inputs `w`, `a`, `b` and the three outputs, all in `[0, q)`.
    #[derive(Debug, PartialEq, Eq)]
    struct Case {
        w: [i16; N],
        ntt_w: [i16; N],
        intt_w: [i16; N],
        a: [i16; N],
        b: [i16; N],
        mul_ntt_ab: [i16; N],
    }

    /// 256 coefficients in `[0, q)`, by FIPS 203's `SampleNTT` rule
    /// (Algorithm 7): three bytes give two 12-bit candidates,
    /// `d1 = C0 + 256 (C1 mod 16)` and `d2 = C1 / 16 + 16 C2`, each kept if
    /// below `q`, `d1` first.
    fn draw(xof: &mut XofReader) -> [i16; N] {
        let mut out = [0i16; N];
        let mut filled = 0;
        while filled < N {
            let mut c = [0u8; 3];
            xof.read_unchecked(&mut c);
            let d1 = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
            let d2 = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
            for d in [d1, d2] {
                if filled < N && d < Q as u16 {
                    out[filled] = d as i16;
                    filled += 1;
                }
            }
        }
        out
    }

    fn into_range(c: i64) -> i16 {
        c.rem_euclid(i64::from(Q)) as i16
    }

    /// FIPS 203 `NTT(w)`, from the portable transform: it carries no
    /// Montgomery factor, so only the reduction into `[0, q)` is needed.
    fn fips_ntt(w: &[i16; N]) -> [i16; N] {
        let mut p = Poly { c: *w };
        p.ntt_portable();
        p.c.map(|c| into_range(i64::from(c)))
    }

    /// FIPS 203 `NTT^-1(w)`, `128^-1` included, from the portable inverse,
    /// which leaves an extra `2^16`: one Montgomery reduction removes it.
    fn fips_intt(w: &[i16; N]) -> [i16; N] {
        let mut p = Poly { c: *w };
        p.inv_ntt_portable();
        p.from_mont();
        p.c.map(|c| into_range(i64::from(c)))
    }

    /// FIPS 203 `MultiplyNTTs(a, b)`, from the portable product, which
    /// divides by `2^16`: multiplying by `2^16 mod q` restores it.
    fn fips_multiply_ntts(a: &[i16; N], b: &[i16; N]) -> [i16; N] {
        let mut p = Poly::ZERO;
        p.basemul_add_portable(&Poly { c: *a }, &Poly { c: *b });
        p.c.map(|c| into_range(i64::from(c) * MONT))
    }

    /// The cases, regenerated: per case, `w`, `a` and `b` drawn in that
    /// order from one SHAKE128 stream over [`SEED`].
    fn generate() -> Vec<Case> {
        let mut x = Shake128::default();
        <Shake128 as Xof>::update(&mut x, SEED);
        let mut xof = x.finalize_reader();
        (0..CASES)
            .map(|_| {
                let w = draw(&mut xof);
                let a = draw(&mut xof);
                let b = draw(&mut xof);
                Case {
                    w,
                    ntt_w: fips_ntt(&w),
                    intt_w: fips_intt(&w),
                    a,
                    b,
                    mul_ntt_ab: fips_multiply_ntts(&a, &b),
                }
            })
            .collect()
    }

    fn pow_mod(base: u64, mut e: u64) -> u64 {
        let q = Q as u64;
        let (mut acc, mut b) = (1u64, base % q);
        while e > 0 {
            if e & 1 == 1 {
                acc = acc * b % q;
            }
            b = b * b % q;
            e >>= 1;
        }
        acc
    }

    /// `BitRev7(i)`: the low seven bits of `i`, reversed.
    fn bitrev7(i: usize) -> u64 {
        u64::from((i as u8).reverse_bits() >> 1)
    }

    /// FIPS 203's `gamma_i = zeta^(2 BitRev7(i) + 1)`, by exponentiation.
    fn gamma(i: usize) -> u64 {
        pow_mod(ZETA, 2 * bitrev7(i) + 1)
    }

    /// `w` reduced modulo `X^2 - gamma_i` for each `i`: the NTT
    /// representation by its definition, computed without the transform or
    /// its table. With `X^2 = gamma`, the even coefficients form the constant
    /// term and the odd ones the `X` term, each a polynomial in `gamma`
    /// evaluated by Horner's rule.
    fn ntt_by_reduction(w: &[i16; N]) -> [i16; N] {
        let q = Q as u64;
        let mut out = [0i16; N];
        for i in 0..N / 2 {
            let g = gamma(i);
            for half in 0..2 {
                out[2 * i + half] =
                    w.iter()
                        .skip(half)
                        .step_by(2)
                        .rev()
                        .fold(0u64, |acc, &c| (acc * g + c as u64) % q) as i16;
            }
        }
        out
    }

    /// FIPS 203 Algorithm 12 for each pair, in `i64`, with `gamma_i`
    /// computed by exponentiation rather than read from a table.
    fn multiply_ntts_direct(a: &[i16; N], b: &[i16; N]) -> [i16; N] {
        let mut out = [0i16; N];
        for i in 0..N / 2 {
            let [a0, a1, b0, b1] = [a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]].map(i64::from);
            let g = gamma(i) as i64;
            out[2 * i] = into_range(a0 * b0 + a1 * b1 * g);
            out[2 * i + 1] = into_range(a0 * b1 + a1 * b0);
        }
        out
    }

    /// `a * b` in `Z_q[X]/(X^256 + 1)`, the slow way: a term of degree 256 or
    /// more wraps with its sign flipped.
    fn schoolbook(a: &[i16; N], b: &[i16; N]) -> [i16; N] {
        let mut acc = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let prod = i64::from(a[i]) * i64::from(b[j]);
                if i + j < N {
                    acc[i + j] += prod;
                } else {
                    acc[i + j - N] -= prod;
                }
            }
        }
        acc.map(into_range)
    }

    /// The conversions are FIPS 203's functions, each checked against a
    /// computation that does not go through the portable transform: `NTT` by
    /// reduction modulo each `X^2 - gamma_i`, `NTT^-1` as `NTT`'s inverse,
    /// `MultiplyNTTs` in `i64`, and the composition against schoolbook
    /// multiplication.
    #[test]
    fn the_reference_has_fips_203_conventions() {
        for (n, case) in generate().iter().enumerate() {
            assert_eq!(case.ntt_w, ntt_by_reduction(&case.w), "case {n}: NTT");
            assert_eq!(fips_intt(&case.ntt_w), case.w, "case {n}: NTT^-1(NTT(w))");
            assert_eq!(fips_ntt(&case.intt_w), case.w, "case {n}: NTT(NTT^-1(w))");
            assert_eq!(
                case.mul_ntt_ab,
                multiply_ntts_direct(&case.a, &case.b),
                "case {n}: MultiplyNTTs"
            );
            let product = fips_intt(&fips_multiply_ntts(&fips_ntt(&case.a), &fips_ntt(&case.b)));
            assert_eq!(product, schoolbook(&case.a, &case.b), "case {n}: product");
        }
    }

    /// Each conversion is needed: without it the checks above fail. And the
    /// product converted is the public `Poly::basemul`'s too.
    #[test]
    fn the_conversions_are_not_vacuous() {
        let case = &generate()[0];
        let mut raw = Poly { c: case.w };
        raw.inv_ntt_portable();
        let raw = raw.c.map(|c| into_range(i64::from(c)));
        assert_ne!(
            raw, case.intt_w,
            "inv_ntt_portable carries a factor of 2^16"
        );
        let mut raw = Poly::ZERO;
        raw.basemul_add_portable(&Poly { c: case.a }, &Poly { c: case.b });
        assert_eq!(raw, Poly { c: case.a }.basemul(&Poly { c: case.b }));
        let raw = raw.c.map(|c| into_range(i64::from(c)));
        assert_ne!(raw, case.mul_ntt_ab, "basemul_add_portable divides by 2^16");
    }

    fn read_file() -> ic_json::Json {
        let path = match std::env::var_os("IC_TEST_VECTORS") {
            Some(dir) => std::path::PathBuf::from(dir).join("mlkem-ntt-reference.json"),
            None => std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE),
        };
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        ic_json::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn field(case: &ic_json::Json, name: &str) -> [i16; N] {
        let items = case
            .get(name)
            .and_then(ic_json::Json::as_array)
            .unwrap_or_else(|| panic!("{name}: missing or not an array"));
        assert_eq!(items.len(), N, "{name}: length");
        core::array::from_fn(|i| {
            let v = items[i].as_i64().expect("an integer");
            assert!((0..i64::from(Q)).contains(&v), "{name}[{i}] = {v}");
            v as i16
        })
    }

    /// The committed file is what the code produces, every case, so it cannot
    /// drift from the portable transform it claims to come from.
    #[test]
    fn the_committed_reference_matches_the_code() {
        let file = read_file();
        for key in [
            "source",
            "commit",
            "conventions",
            "generator",
            "seed",
            "sampling",
            "note",
        ] {
            assert!(
                file.get(key).and_then(ic_json::Json::as_str).is_some(),
                "header {key}"
            );
        }
        assert_eq!(
            file.get("seed").and_then(ic_json::Json::as_str),
            core::str::from_utf8(SEED).ok()
        );
        let cases = file
            .get("cases")
            .and_then(ic_json::Json::as_array)
            .expect("cases");
        let want = generate();
        assert_eq!(cases.len(), want.len(), "case count");
        for (n, (got, want)) in cases.iter().zip(want.iter()).enumerate() {
            let got = Case {
                w: field(got, "w"),
                ntt_w: field(got, "ntt_w"),
                intt_w: field(got, "intt_w"),
                a: field(got, "a"),
                b: field(got, "b"),
                mul_ntt_ab: field(got, "mul_ntt_ab"),
            };
            assert_eq!(&got, want, "case {n}");
        }
    }

    fn array(out: &mut String, name: &str, values: &[i16; N], last: bool) {
        use core::fmt::Write as _;
        let _ = write!(out, "   \"{name}\": [");
        for (i, v) in values.iter().enumerate() {
            let _ = write!(out, "{}{v}", if i == 0 { "" } else { ", " });
        }
        out.push_str(if last { "]\n" } else { "],\n" });
    }

    /// Writes the file. Run on purpose, naming the commit the portable code
    /// is at:
    ///
    /// ```text
    /// IC_NTT_REF_COMMIT=<hash> cargo test -p ic-mlkem --lib \
    ///     ironproof::reference::generate_reference_file -- --ignored
    /// ```
    #[test]
    #[ignore = "writes testvectors/mlkem-ntt-reference.json"]
    fn generate_reference_file() {
        let commit = std::env::var("IC_NTT_REF_COMMIT")
            .expect("set IC_NTT_REF_COMMIT to the commit the portable code is at");
        let seed = core::str::from_utf8(SEED).unwrap();
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(" \"algorithm\": \"ML-KEM NTT, NTT^-1 and MultiplyNTTs (FIPS 203 Algorithms 9, 10, 11 and 12)\",\n");
        out.push_str(&format!(
            " \"source\": \"Produced from IronCrypto's portable (scalar) reference in crates/ic-mlkem/src/poly.rs at commit {commit}, which passes NIST's ACVP ML-KEM-512, -768 and -1024 key generation and encapsulation vectors (crates/ironcrypto/tests/vectors.rs).\",\n"
        ));
        out.push_str(&format!(" \"commit\": \"{commit}\",\n"));
        out.push_str(" \"conventions\": \"FIPS 203: every value a plain residue in [0, q), q = 3329, zeta = 17. ntt_w = NTT(w) (Algorithm 9), in FIPS 203's order: (ntt_w[2i], ntt_w[2i+1]) is w mod (X^2 - zeta^(2 BitRev7(i) + 1)), constant term first; intt_w = NTT^-1(w) (Algorithm 10), the factor 128^-1 = 3303 included; mul_ntt_ab = MultiplyNTTs(a, b) (Algorithms 11 and 12), a and b taken as NTT-domain inputs, pair i multiplied mod (X^2 - zeta^(2 BitRev7(i) + 1)). No Montgomery factor anywhere: the portable inverse's extra 2^16 and the portable product's 2^-16 are removed, as crates/ic-mlkem/src/ironproof.rs documents.\",\n");
        out.push_str(" \"generator\": \"crates/ic-mlkem/src/ironproof.rs, generate_reference_file (ignored test); the_committed_reference_matches_the_code regenerates every case and compares\",\n");
        out.push_str(&format!(" \"seed\": \"{seed}\",\n"));
        out.push_str(" \"sampling\": \"One SHAKE128 stream over the seed's ASCII bytes. Per case, w, a and b in that order, 256 coefficients each, by FIPS 203's SampleNTT rule (Algorithm 7): three bytes C0, C1, C2 give d1 = C0 + 256 (C1 mod 16) and d2 = floor(C1 / 16) + 16 C2, each kept if below q, d1 first.\",\n");
        out.push_str(" \"note\": \"A self-consistency reference from this implementation, not an external vector. Checked in the generator against NTT by direct reduction of w mod each X^2 - zeta^(2 BitRev7(i) + 1), NTT^-1(NTT(w)) = w and NTT(NTT^-1(w)) = w, MultiplyNTTs against Algorithm 12's products in i64, and NTT^-1(MultiplyNTTs(NTT(a), NTT(b))) against schoolbook multiplication mod (X^256 + 1, q).\",\n");
        out.push_str(" \"cases\": [\n");
        let cases = generate();
        for (n, case) in cases.iter().enumerate() {
            out.push_str("  {\n");
            array(&mut out, "w", &case.w, false);
            array(&mut out, "ntt_w", &case.ntt_w, false);
            array(&mut out, "intt_w", &case.intt_w, false);
            array(&mut out, "a", &case.a, false);
            array(&mut out, "b", &case.b, false);
            array(&mut out, "mul_ntt_ab", &case.mul_ntt_ab, true);
            out.push_str(if n + 1 == cases.len() {
                "  }\n"
            } else {
                "  },\n"
            });
        }
        out.push_str(" ]\n}\n");
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE);
        std::fs::write(&path, out).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
}

/// The text the AVX2 driver pin compares against, whitespace and `//`
/// comments ignored. This is `crate::avx2::ntt` as it stood at IronCrypto
/// 234cd73, the commit at which IronProof proved the blocks it calls:
/// `ntt_top` at coefficient 0, then at coefficient 16, then `ntt_bottom` on
/// the whole polynomial.
///
/// `unsafe` ends its line here only because `scripts/check-safety-comments.py`
/// reads this string as code; the comparison does not see line breaks.
const PINNED_NTT: &str = "
pub(crate) unsafe
fn ntt(c: &mut [i16; N]) {
    let p = c.as_mut_ptr();
    unsafe
    {
        for i in 0..2 {
            k::ntt_top(p.add(16 * i));
        }
        k::ntt_bottom(p);
    }
}";

/// `crate::avx2::inv_ntt`, likewise, at 234cd73: `inv_ntt_bottom` on the
/// whole polynomial, then `inv_ntt_top` at coefficient 0, then at 16.
const PINNED_INV_NTT: &str = "
pub(crate) unsafe
fn inv_ntt(c: &mut [i16; N]) {
    let p = c.as_mut_ptr();
    unsafe
    {
        k::inv_ntt_bottom(p);
        for i in 0..2 {
            k::inv_ntt_top(p.add(16 * i));
        }
    }
}";

const PIN_MESSAGE: &str = "the AVX2 NTT driver changed; IronProof's ML-KEM composition (driver \
     order and block proofs at 234cd73) must be re-read before this pin is updated -- see \
     docs/FIPS.md";

/// The function `pub(crate) unsafe fn <name>(` in `source`, from that text to
/// its closing brace. `None` unless the signature occurs exactly once and its
/// braces balance.
fn function_text<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    const PREFIX: &str = "pub(crate) unsafe fn ";
    let mut found = source
        .match_indices(PREFIX)
        .map(|(at, _)| at)
        .filter(|&at| {
            let rest = &source[at + PREFIX.len()..];
            rest.starts_with(name) && rest[name.len()..].starts_with('(')
        });
    let start = found.next()?;
    if found.next().is_some() {
        return None;
    }
    let open = start + source[start..].find('{')?;
    let mut depth = 0usize;
    for (i, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&source[start..open + i + 1]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whitespace-separated tokens of `text`, each line cut at `//`.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .flat_map(str::split_whitespace)
}

/// Whether `source` holds both driver functions exactly as pinned.
fn driver_matches_pin(source: &str) -> bool {
    [("ntt", PINNED_NTT), ("inv_ntt", PINNED_INV_NTT)]
        .iter()
        .all(|(name, pinned)| {
            function_text(source, name).is_some_and(|got| tokens(got).eq(tokens(pinned)))
        })
}

/// The pin: the bodies of `crate::avx2::ntt` and `crate::avx2::inv_ntt`, read
/// from `avx2.rs` with `include_str!`, compared token for token (whitespace
/// and `//` comments ignored) with their text at IronCrypto 234cd73, the
/// commit at which IronProof proved the four transform blocks.
///
/// What it establishes: the source still calls the blocks in the order, with
/// the pointer offsets and loop counts, that IronProof's composition reads.
///
/// What it does not: it reads source text, not the compiled code, so it says
/// nothing about how the driver is compiled, and nothing about the blocks
/// themselves or the constant table (`avx2_kernels::CONSTS`) they load their
/// zetas from. Those live in `avx2_kernels.rs` and are IronProof's targets,
/// proved at 234cd73; this test does not notice a change there. It does not
/// check that the AVX2 path is the one taken (that is `crate::poly`'s
/// dispatch), nor that the driver computes FIPS 203's `NTT`: that is
/// IronProof's composition, and `poly`'s tests hold the AVX2 driver to the
/// portable code's integers. Runs on every host, with or without `std` or
/// AVX2.
#[test]
fn the_avx2_ntt_driver_is_the_one_ironproof_read() {
    assert!(driver_matches_pin(include_str!("avx2.rs")), "{PIN_MESSAGE}");
}

/// The pin is not vacuous: a changed offset, a moved call, a changed loop
/// count or a swapped table fails it, and a comment does not.
///
/// The ML-KEM blocks take no table argument: each loads its zetas from
/// `avx2_kernels::CONSTS` at offsets fixed in its own text, so the table a
/// call uses is chosen by which block it calls, and a swapped table is a call
/// to the other direction's block.
#[test]
fn the_driver_pin_refuses_a_changed_driver() {
    let source = include_str!("avx2.rs");
    let check = |from: &str, to: &str, want: bool| {
        assert_eq!(
            source.matches(from).count(),
            1,
            "{from:?} occurs once in avx2.rs"
        );
        let edited = source.replacen(from, to, 1);
        assert_eq!(driver_matches_pin(&edited), want, "{from:?} -> {to:?}");
    };
    // Offsets.
    check(
        "k::ntt_top(p.add(16 * i))",
        "k::ntt_top(p.add(8 * i))",
        false,
    );
    check(
        "k::inv_ntt_top(p.add(16 * i))",
        "k::inv_ntt_top(p.add(8 * i))",
        false,
    );
    check("k::ntt_bottom(p);", "k::ntt_bottom(p.add(16));", false);
    // Moved calls: each body's two steps in the other order.
    check(
        "for i in 0..2 {
            k::ntt_top(p.add(16 * i));
        }
        k::ntt_bottom(p);",
        "k::ntt_bottom(p);
        for i in 0..2 {
            k::ntt_top(p.add(16 * i));
        }",
        false,
    );
    check(
        "k::inv_ntt_bottom(p);
        for i in 0..2 {
            k::inv_ntt_top(p.add(16 * i));
        }",
        "for i in 0..2 {
            k::inv_ntt_top(p.add(16 * i));
        }
        k::inv_ntt_bottom(p);",
        false,
    );
    // A loop count.
    check(
        "for i in 0..2 {
            k::ntt_top",
        "for i in 0..1 {
            k::ntt_top",
        false,
    );
    // Swapped tables: the other direction's block, and so its zetas.
    check("k::ntt_bottom(p);", "k::inv_ntt_bottom(p);", false);
    check("k::inv_ntt_top(p.add", "k::ntt_top(p.add", false);
    // A comment and a blank line change nothing.
    check(
        "let p = c.as_mut_ptr();
    // SAFETY: as in `ntt`",
        "let p = c.as_mut_ptr();

    // a remark
    // SAFETY: as in `ntt`",
        true,
    );
}
