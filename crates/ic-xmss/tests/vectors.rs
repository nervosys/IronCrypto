//! Every case in `tests/data/xmss.rsp` verifies, and is refused once changed.
//!
//! The file is written by `scripts/gen_xmss_vectors.py`, whose docstring and
//! `docs/FIPS.md` give each source:
//!
//! - `rfc9802-appendix-*`: RFC 9802 appendices B and C, the two self-signed
//!   certificates, XMSS-SHA2_10_256 and XMSSMT-SHA2_20/2_256. Published values.
//! - `liboqs:*`: liboqs tests/KATs/sig_stfl/xmss at commit 43f2367590aa,
//!   produced by the XMSS reference implementation. Another implementation's
//!   published vectors.
//! - `xmss-reference-vectors:*`: xmss-reference test/vectors.c's outputs,
//!   recorded as digests in go-xmssmt api_test.go at commit 2c111cff0300, and
//!   rebuilt in full by the script's transcription of RFC 8391, which must
//!   reproduce both digests of each.
//! - `transcription:*`: that transcription's own signatures, on leaves chosen
//!   to vary the left/right choice up the tree.
//! - `expect = unsupported`: public keys from liboqs for RFC 8391 sets that
//!   SP 800-208 does not approve.

use ic_core::ErrorKind;
use std::collections::BTreeSet;

struct Case {
    source: String,
    multi: bool,
    expect_verify: bool,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).unwrap();
    out
}

fn cases() -> Vec<Case> {
    let text = include_str!("data/xmss.rsp");
    let mut out = Vec::new();
    for record in text.split("\n\n").skip(1) {
        let mut source = String::new();
        let (mut multi, mut expect_verify) = (false, false);
        let (mut pk, mut msg, mut sig) = (Vec::new(), Vec::new(), Vec::new());
        for line in record.lines() {
            let (k, v) = line.split_once(" = ").unwrap();
            match k {
                "source" => source = v.to_string(),
                "kind" => multi = v == "xmssmt",
                "expect" => expect_verify = v == "verify",
                "pk" => pk = hex(v),
                "msg" => msg = hex(v),
                "sig" => sig = hex(v),
                _ => panic!("unknown field {k}"),
            }
        }
        out.push(Case {
            source,
            multi,
            expect_verify,
            pk,
            msg,
            sig,
        });
    }
    out
}

fn run(multi: bool, pk: &[u8], msg: &[u8], sig: &[u8]) -> ic_core::Result<()> {
    if multi {
        ic_xmss::verify_mt(pk, msg, sig)
    } else {
        ic_xmss::verify(pk, msg, sig)
    }
}

/// The file holds what the script says it does, and every approved hash
/// is covered for both schemes, n = 24 included.
#[test]
fn the_file_covers_every_hash_for_both_schemes() {
    let all = cases();
    let verifying: Vec<_> = all.iter().filter(|c| c.expect_verify).collect();
    assert_eq!(verifying.len(), 39);
    assert_eq!(all.len() - verifying.len(), 17);

    let mut xmss_codes = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    for c in &verifying {
        let p = if c.multi {
            ic_xmss::parameters_mt(&c.pk).unwrap()
        } else {
            ic_xmss::parameters(&c.pk).unwrap()
        };
        if !c.multi {
            xmss_codes.insert(p.typecode);
        }
        hashes.insert((c.multi, p.hash.id()));
    }
    // All twelve XMSS sets of SP 800-208.
    let expected: BTreeSet<u32> = [
        1, 2, 3, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    ]
    .into_iter()
    .collect();
    assert_eq!(xmss_codes, expected);
    for multi in [false, true] {
        for hash in ["sha256", "sha256/192", "shake256/256", "shake256/192"] {
            assert!(
                hashes.contains(&(multi, hash)),
                "{hash}, multi-tree {multi}"
            );
        }
    }
}

/// All failures are listed, not just the first, so that a change that
/// breaks only some parameter sets says which.
#[test]
fn every_case_verifies() {
    let failed: Vec<_> = cases()
        .iter()
        .filter(|c| c.expect_verify && run(c.multi, &c.pk, &c.msg, &c.sig).is_err())
        .map(|c| c.source.clone())
        .collect();
    assert!(
        failed.is_empty(),
        "{} did not verify: {failed:#?}",
        failed.len()
    );
}

/// Positions across the whole signature: every byte of the index, the
/// randomizer, and points spread over the WOTS+ signatures and paths of
/// every layer.
fn positions(len: usize, index_len: usize) -> Vec<usize> {
    let mut at: Vec<usize> = (0..index_len + 1).collect();
    at.extend((1..24).map(|i| i * len / 24));
    at.push(len - 1);
    at
}

#[test]
fn every_case_is_refused_once_changed() {
    for c in cases().iter().filter(|c| c.expect_verify) {
        let refused = |pk: &[u8], msg: &[u8], sig: &[u8], what: &str| {
            let e = run(c.multi, pk, msg, sig).expect_err(&format!("{}: {what}", c.source));
            assert_eq!(
                e.kind(),
                ErrorKind::AuthenticationFailed,
                "{}: {what}",
                c.source
            );
        };

        // The message changed, lengthened and shortened.
        let mut m = c.msg.clone();
        if m.is_empty() {
            m.push(0);
        } else {
            m[0] ^= 1;
        }
        refused(&c.pk, &m, &c.sig, "message changed");
        let mut m = c.msg.clone();
        m.push(0);
        refused(&c.pk, &m, &c.sig, "message lengthened");
        if !c.msg.is_empty() {
            refused(
                &c.pk,
                &c.msg[..c.msg.len() - 1],
                &c.sig,
                "message shortened",
            );
        }

        // A bit of the signature changed.
        let index_len = if c.multi {
            let p = ic_xmss::parameters_mt(&c.pk).unwrap();
            (p.height as usize).div_ceil(8)
        } else {
            4
        };
        for at in positions(c.sig.len(), index_len) {
            let mut s = c.sig.clone();
            s[at] ^= 0x10;
            refused(&c.pk, &c.msg, &s, &format!("signature byte {at} changed"));
        }
        // Truncated and extended.
        refused(
            &c.pk,
            &c.msg,
            &c.sig[..c.sig.len() - 1],
            "signature truncated",
        );
        let mut s = c.sig.clone();
        s.push(0);
        refused(&c.pk, &c.msg, &s, "signature extended");

        // The root and the seed of the key changed.
        let n = (c.pk.len() - 4) / 2;
        for at in [4, 4 + n - 1, 4 + n, 4 + 2 * n - 1] {
            let mut k = c.pk.clone();
            k[at] ^= 1;
            refused(&k, &c.msg, &c.sig, &format!("key byte {at} changed"));
        }

        // Under the other scheme the same bytes are a different parameter
        // set, or none: refused either way, and never accepted.
        let other = if c.multi {
            ic_xmss::verify(&c.pk, &c.msg, &c.sig)
        } else {
            ic_xmss::verify_mt(&c.pk, &c.msg, &c.sig)
        };
        assert!(
            other.is_err(),
            "{}: verified under the other scheme",
            c.source
        );
    }
}

/// RFC 8391's SHA-512, SHAKE128 and SHAKE256/512 sets are refused as
/// unsupported, whatever the signature: SP 800-208 does not approve them.
#[test]
fn unapproved_sets_are_refused() {
    for c in cases().iter().filter(|c| !c.expect_verify) {
        let e = run(c.multi, &c.pk, b"", &[]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{}", c.source);
        let e = if c.multi {
            ic_xmss::parameters_mt(&c.pk)
        } else {
            ic_xmss::parameters(&c.pk)
        }
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{}", c.source);
    }
}
