//! Test-only support for IronProof's Lean proof about this crate's NTT.
//!
//! IronProof proves in Lean that its own transcriptions of FIPS 204's `NTT`,
//! `NTT^-1` and `MultiplyNTT` (Algorithms 41, 42 and 45) compose to
//! negacyclic multiplication modulo `X^256 + 1` and `q`, and that the AVX2
//! kernels driven by `crate::avx2` compute them. Two things here support
//! that, and neither is a proof.
//!
//! # A reference file for the transcription
//!
//! `testvectors/mldsa-ntt-reference.json` holds 64 cases of the three
//! functions computed by the portable code in [`crate::poly`], converted to
//! FIPS 204's conventions: plain residues in `[0, q)`, no Montgomery factor,
//! `NTT^-1` including its `256^-1`. It is a self-consistency reference from
//! this implementation, not an external vector. The portable code is what the
//! ACVP ML-DSA vectors exercise on every CPU without AVX2 (and, under QEMU,
//! in `scripts/test-aarch64.sh`), and the AVX2 forms are tested to produce
//! its integers exactly (`poly`'s
//! `the_avx2_arithmetic_matches_the_portable_arithmetic_exactly`).
//!
//! The portable code's conventions, and the conversion each output takes:
//!
//! - `Poly::ntt_portable` multiplies by zetas stored as `zeta * 2^32 mod q`
//!   through a Montgomery reduction, which divides by `2^32`: each product is
//!   `zeta * x`, so the output is FIPS 204's `NTT(w)` congruent mod `q`, with
//!   no Montgomery factor, lazily reduced (below `9q` in magnitude for inputs
//!   below `q`). Conversion: reduce into `[0, q)`.
//! - `Poly::inv_ntt_portable` uses the same zetas, negated, and ends with a
//!   Montgomery multiplication by `41978 = 2^64 / 256 mod q`: it computes
//!   `2^32 * NTT^-1(w)`, the `256^-1` included and one Montgomery factor
//!   extra (the reference implementation's `invntt_tomont`). Conversion: one
//!   Montgomery reduction (`Poly::from_mont`, `* 2^-32`), then into `[0, q)`.
//! - `Poly::pointwise_portable` is one Montgomery reduction per product:
//!   `a * b * 2^-32`. Conversion: multiply by `2^32 mod q` (`MONT`), then
//!   into `[0, q)`.
//!
//! The tests below check each conversion against something that does not go
//! through the transform code: `NTT` against direct evaluation at FIPS 204's
//! roots `zeta^(2 BitRev8(i) + 1)`, `zeta = 1753`; `MultiplyNTT` against the
//! product taken in `i64`; and the composition against schoolbook negacyclic
//! multiplication.
//!
//! # A pin on the AVX2 driver
//!
//! IronProof's composition reads the call order of `crate::avx2::ntt` and
//! `crate::avx2::inv_ntt` by hand, at IronCrypto 054f2c2. A change to either
//! body leaves its kernel proofs standing and its composition describing code
//! that no longer exists, so a test here fails on any change to them.

/// The text the AVX2 driver pin compares against, whitespace and `//`
/// comments ignored. This is `crate::avx2::ntt` as IronProof read it at
/// IronCrypto 054f2c2, unchanged at 9c5b6d7.
///
/// `unsafe` ends its line here only because `scripts/check-safety-comments.py`
/// reads this string as code; the comparison does not see line breaks.
const PINNED_NTT: &str = "
pub(crate) unsafe
fn ntt(c: &mut [i32; N]) {
    let p = c.as_mut_ptr();
    unsafe
    {
        for i in 0..4 {
            k::ntt_top(p.add(8 * i));
        }
        for (b, z) in k::NTT_ZETAS.iter().enumerate() {
            k::ntt_bottom(p.add(64 * b), z.0.as_ptr());
        }
    }
}";

/// `crate::avx2::inv_ntt`, likewise.
const PINNED_INV_NTT: &str = "
pub(crate) unsafe
fn inv_ntt(c: &mut [i32; N]) {
    let p = c.as_mut_ptr();
    unsafe
    {
        for (b, z) in k::INV_NTT_ZETAS.iter().enumerate() {
            k::inv_ntt_bottom(p.add(64 * b), z.0.as_ptr());
        }
        for i in 0..4 {
            k::inv_ntt_top(p.add(8 * i));
        }
    }
}";

const PIN_MESSAGE: &str = "the AVX2 NTT driver changed; IronProof's ML-DSA composition (driver \
     model read at 054f2c2) must be re-read before this pin is updated -- see docs/GRAVIOLA.md";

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

/// The pin. Runs on every host: it reads the source, not the code.
#[test]
fn the_avx2_ntt_driver_is_the_one_ironproof_read() {
    assert!(driver_matches_pin(include_str!("avx2.rs")), "{PIN_MESSAGE}");
}

/// The pin is not vacuous: one offset changed, one call moved, or one table
/// swapped fails it, and comments and layout do not.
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
    check(
        "k::ntt_bottom(p.add(64 * b)",
        "k::ntt_bottom(p.add(32 * b)",
        false,
    );
    check(
        "k::ntt_top(p.add(8 * i))",
        "k::ntt_top(p.add(4 * i))",
        false,
    );
    check("k::INV_NTT_ZETAS.iter()", "k::NTT_ZETAS.iter()", false);
    check(
        "for i in 0..4 {
            k::inv_ntt_top",
        "for i in 0..3 {
            k::inv_ntt_top",
        false,
    );
    check(
        "let p = c.as_mut_ptr();
    // SAFETY: AVX2, as",
        "let p = c.as_mut_ptr();

    // a remark
    // SAFETY: AVX2, as",
        true,
    );
}

mod reference {
    use crate::poly::{Poly, MONT, N, Q};
    use ic_core::traits::internal::Xof;
    use ic_hash::{Shake128, XofReader};
    use std::{format, string::String, vec::Vec};

    /// The cases' seed: SHAKE128 of exactly these bytes.
    const SEED: &[u8] = b"IronCrypto ML-DSA NTT reference for IronProof, v1";

    /// Cases in the file.
    const CASES: usize = 64;

    /// Where the file lives, from this crate's manifest directory.
    const FILE: &str = "../../testvectors/mldsa-ntt-reference.json";

    /// One case: inputs `w`, `a`, `b` and the three outputs, all in `[0, q)`.
    #[derive(Debug, PartialEq, Eq)]
    struct Case {
        w: [i32; N],
        ntt_w: [i32; N],
        intt_w: [i32; N],
        a: [i32; N],
        b: [i32; N],
        mul_ntt_ab: [i32; N],
    }

    /// 256 coefficients in `[0, q)`, by FIPS 204's `CoeffFromThreeBytes`
    /// rule (Algorithm 14): three bytes little-endian, the top bit of the
    /// third cleared, kept if below `q`.
    fn draw(xof: &mut XofReader) -> [i32; N] {
        let mut out = [0i32; N];
        let mut filled = 0;
        while filled < N {
            let mut b = [0u8; 3];
            xof.read_unchecked(&mut b);
            let v = i32::from(b[0]) | (i32::from(b[1]) << 8) | (i32::from(b[2] & 0x7f) << 16);
            if v < Q {
                out[filled] = v;
                filled += 1;
            }
        }
        out
    }

    fn into_range(c: i64) -> i32 {
        c.rem_euclid(i64::from(Q)) as i32
    }

    /// FIPS 204 `NTT(w)`, from the portable transform: it carries no
    /// Montgomery factor, so only the reduction into `[0, q)` is needed.
    fn fips_ntt(w: &[i32; N]) -> [i32; N] {
        let mut p = Poly { c: *w };
        p.ntt_portable();
        p.c.map(|c| into_range(i64::from(c)))
    }

    /// FIPS 204 `NTT^-1(w)`, `256^-1` included, from the portable inverse,
    /// which leaves an extra `2^32`: one Montgomery reduction removes it.
    fn fips_intt(w: &[i32; N]) -> [i32; N] {
        let mut p = Poly { c: *w };
        p.inv_ntt_portable();
        p.from_mont();
        p.c.map(|c| into_range(i64::from(c)))
    }

    /// FIPS 204 `MultiplyNTT(a, b)`, from the portable product, which
    /// divides by `2^32`: multiplying by `2^32 mod q` restores it.
    fn fips_multiply_ntt(a: &[i32; N], b: &[i32; N]) -> [i32; N] {
        let p = Poly { c: *a }.pointwise_portable(&Poly { c: *b });
        p.c.map(|c| into_range(i64::from(c) * i64::from(MONT)))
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
                    mul_ntt_ab: fips_multiply_ntt(&a, &b),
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

    /// `w` evaluated at `zeta^(2 BitRev8(i) + 1)` for each `i`, `zeta = 1753`
    /// (FIPS 204): the NTT representation by its definition, computed by
    /// Horner's rule without the transform or its tables.
    fn ntt_by_evaluation(w: &[i32; N]) -> [i32; N] {
        let q = Q as u64;
        core::array::from_fn(|i| {
            let root = pow_mod(1753, 2 * u64::from((i as u8).reverse_bits()) + 1);
            w.iter()
                .rev()
                .fold(0u64, |acc, &c| (acc * root + c as u64) % q) as i32
        })
    }

    /// `a * b` in `Z_q[X]/(X^256 + 1)`, the slow way: a term of degree 256 or
    /// more wraps with its sign flipped.
    fn schoolbook(a: &[i32; N], b: &[i32; N]) -> [i32; N] {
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

    /// The conversions are FIPS 204's functions, each checked against a
    /// computation that does not go through the portable transform: `NTT` by
    /// evaluation at the roots, `NTT^-1` as `NTT`'s inverse, `MultiplyNTT` in
    /// `i64`, and the composition against schoolbook multiplication.
    #[test]
    fn the_reference_has_fips_204_conventions() {
        for (n, case) in generate().iter().enumerate() {
            assert_eq!(case.ntt_w, ntt_by_evaluation(&case.w), "case {n}: NTT");
            assert_eq!(fips_intt(&case.ntt_w), case.w, "case {n}: NTT^-1(NTT(w))");
            assert_eq!(fips_ntt(&case.intt_w), case.w, "case {n}: NTT(NTT^-1(w))");
            let direct: [i32; N] =
                core::array::from_fn(|i| into_range(i64::from(case.a[i]) * i64::from(case.b[i])));
            assert_eq!(case.mul_ntt_ab, direct, "case {n}: MultiplyNTT");
            let product = fips_intt(&fips_multiply_ntt(&fips_ntt(&case.a), &fips_ntt(&case.b)));
            assert_eq!(product, schoolbook(&case.a, &case.b), "case {n}: product");
        }
    }

    /// Each conversion is needed: without it the checks above fail.
    #[test]
    fn the_conversions_are_not_vacuous() {
        let case = &generate()[0];
        let mut raw = Poly { c: case.w };
        raw.inv_ntt_portable();
        let raw = raw.c.map(|c| into_range(i64::from(c)));
        assert_ne!(
            raw, case.intt_w,
            "inv_ntt_portable carries a factor of 2^32"
        );
        let raw = Poly { c: case.a }.pointwise_portable(&Poly { c: case.b });
        let raw = raw.c.map(|c| into_range(i64::from(c)));
        assert_ne!(raw, case.mul_ntt_ab, "pointwise_portable divides by 2^32");
    }

    fn read_file() -> ic_json::Json {
        let path = match std::env::var_os("IC_TEST_VECTORS") {
            Some(dir) => std::path::PathBuf::from(dir).join("mldsa-ntt-reference.json"),
            None => std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE),
        };
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        ic_json::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn field(case: &ic_json::Json, name: &str) -> [i32; N] {
        let items = case
            .get(name)
            .and_then(ic_json::Json::as_array)
            .unwrap_or_else(|| panic!("{name}: missing or not an array"));
        assert_eq!(items.len(), N, "{name}: length");
        core::array::from_fn(|i| {
            let v = items[i].as_i64().expect("an integer");
            assert!((0..i64::from(Q)).contains(&v), "{name}[{i}] = {v}");
            v as i32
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

    fn array(out: &mut String, name: &str, values: &[i32; N], last: bool) {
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
    /// IC_NTT_REF_COMMIT=<hash> cargo test -p ic-mldsa --lib \
    ///     ironproof::reference::generate_reference_file -- --ignored
    /// ```
    #[test]
    #[ignore = "writes testvectors/mldsa-ntt-reference.json"]
    fn generate_reference_file() {
        let commit = std::env::var("IC_NTT_REF_COMMIT")
            .expect("set IC_NTT_REF_COMMIT to the commit the portable code is at");
        let seed = core::str::from_utf8(SEED).unwrap();
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(" \"algorithm\": \"ML-DSA NTT, NTT^-1 and MultiplyNTT (FIPS 204 Algorithms 41, 42 and 45)\",\n");
        out.push_str(&format!(
            " \"source\": \"Produced from IronCrypto's portable (scalar) reference in crates/ic-mldsa/src/poly.rs at commit {commit}, which passes NIST's ACVP ML-DSA-44, -65 and -87 key generation and signature vectors (crates/ironcrypto/tests/vectors.rs).\",\n"
        ));
        out.push_str(&format!(" \"commit\": \"{commit}\",\n"));
        out.push_str(" \"conventions\": \"FIPS 204: every value a plain residue in [0, q), q = 8380417, zeta = 1753. ntt_w = NTT(w) (Algorithm 41); intt_w = NTT^-1(w) (Algorithm 42), the factor 256^-1 included; mul_ntt_ab = MultiplyNTT(a, b) (Algorithm 45), a and b taken as NTT-domain inputs, the coefficient-wise product mod q. No Montgomery factor anywhere: the portable inverse's extra 2^32 and the portable product's 2^-32 are removed, as crates/ic-mldsa/src/ironproof.rs documents.\",\n");
        out.push_str(" \"generator\": \"crates/ic-mldsa/src/ironproof.rs, generate_reference_file (ignored test); the_committed_reference_matches_the_code regenerates every case and compares\",\n");
        out.push_str(&format!(" \"seed\": \"{seed}\",\n"));
        out.push_str(" \"sampling\": \"One SHAKE128 stream over the seed's ASCII bytes. Per case, w, a and b in that order, 256 coefficients each, by FIPS 204's CoeffFromThreeBytes rule: three bytes little-endian, the top bit of the third cleared, kept if below q.\",\n");
        out.push_str(" \"note\": \"A self-consistency reference from this implementation, not an external vector. Checked in the generator against NTT by direct evaluation at zeta^(2 BitRev8(i) + 1), NTT^-1(NTT(w)) = w, MultiplyNTT against the product mod q, and NTT^-1(MultiplyNTT(NTT(a), NTT(b))) against schoolbook multiplication mod (X^256 + 1, q).\",\n");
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
