// Provenance of every file read here: crates/ic-hash/testdata/sha1dc/PROVENANCE.md.

use super::*;
use std::vec::Vec;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/sha1dc/");

fn read(name: &str) -> Vec<u8> {
    std::fs::read(std::format!("{DATA}{name}")).unwrap()
}

fn hex(d: &[u8]) -> std::string::String {
    ic_core::codec::hex(d)
}

/// SHA-1 with no detection: what the digest is, collision or not.
fn plain(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1Dc::new();
    let mut ihv = IV;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in padded.chunks_exact(64) {
        let mut w = [Wrapping(0u32); 80];
        for (t, word) in block.chunks_exact(4).enumerate() {
            w[t] = Wrapping(u32::from_be_bytes(word.try_into().unwrap()));
        }
        for t in 16..80 {
            w[t] = Wrapping(
                (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16])
                    .0
                    .rotate_left(1),
            );
        }
        ihv = compress(&ihv, &w).0;
    }
    h.ihv = ihv;
    let mut out = [0u8; 20];
    for (o, x) in out.chunks_exact_mut(4).zip(h.ihv) {
        o.copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// FIPS 180-2 appendix A.1 through A.3.
#[test]
fn the_standard_examples() {
    let cases: [(&[u8], &str); 3] = [
        (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
        ),
        (
            &[b'a'; 1_000_000],
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
        ),
    ];
    for (m, want) in cases {
        assert_eq!(hex(&Sha1Dc::digest(m).unwrap()), want);
    }
    assert_eq!(
        hex(&Sha1Dc::digest(b"").unwrap()),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    <Sha1Dc as ic_core::traits::SelfTest>::self_test().unwrap();
}

/// Every length from 0 to 299, against digests OpenSSL computed, and the
/// same inputs fed in every split of two pieces up to 130 bytes.
#[test]
fn every_length_and_every_split() {
    let want = std::string::String::from_utf8(read("lengths.txt")).unwrap();
    for (n, want) in want.lines().enumerate() {
        let m: Vec<u8> = (0..n).map(|i| ((i * 7 + n) & 0xff) as u8).collect();
        assert_eq!(hex(&Sha1Dc::digest(&m).unwrap()), want, "length {n}");
        assert_eq!(hex(&plain(&m)), want, "length {n}, undetected");
        if n <= 130 {
            for cut in 0..=n {
                let mut h = Sha1Dc::new();
                h.update(&m[..cut]);
                h.update(&m[cut..]);
                assert_eq!(hex(&h.finalize().unwrap()), want, "length {n}, cut {cut}");
            }
        }
    }
    let m: Vec<u8> = (0..300).map(|i| (i * 13) as u8).collect();
    let mut h = Sha1Dc::new();
    for b in &m {
        h.update(core::slice::from_ref(b));
    }
    assert_eq!(h.finalize().unwrap(), Sha1Dc::digest(&m).unwrap());
}

/// SHAttered (Stevens, Bursztein, Karpman, Albertini, Markov, 2017): the
/// first 320 bytes of its two PDFs, which differ in bytes 192 to 319 and
/// already collide. Both are refused, and the refusal comes in the block
/// that completes the collision, not before.
#[test]
fn shattered_is_refused() {
    let a = read("shattered-1-prefix.bin");
    let b = read("shattered-2-prefix.bin");
    assert_ne!(a, b);
    assert_eq!(plain(&a), plain(&b), "the pair is a collision");
    for m in [&a, &b] {
        assert_eq!(Sha1Dc::digest(m), Err(COLLISION));
        let mut h = Sha1Dc::new();
        h.update(&m[..256]);
        assert!(!h.collision_detected(), "flagged before the second block");
        h.update(&m[256..]);
        assert!(h.collision_detected());
        // A collision anywhere poisons the rest of the input.
        h.update(b"anything after");
        assert_eq!(h.finalize(), Err(COLLISION));
    }
}

/// SHA-1 is a Shambles (Leurent and Peyrin, 2020): a chosen-prefix
/// collision, two 640-byte messages that differ from their second byte.
#[test]
fn sha_mbles_is_refused() {
    let a = read("sha-mbles-1.bin");
    let b = read("sha-mbles-2.bin");
    assert_ne!(a, b);
    assert_eq!(hex(&plain(&a)), "8ac60ba76f1999a1ab70223f225aefdc78d4ddc0");
    assert_eq!(plain(&a), plain(&b));
    assert_eq!(Sha1Dc::digest(&a), Err(COLLISION));
    assert_eq!(Sha1Dc::digest(&b), Err(COLLISION));
}

/// The reference's own test of the recompression: a collision of
/// reduced-step SHA-1, which full SHA-1 does not collide on. Its Makefile
/// expects the plain digest a56374e1... from the detecting hash, and a
/// detection only when reduced-step collisions are looked for.
#[test]
fn the_reduced_step_collision_is_found_only_when_asked() {
    let m = read("sha1_reducedsha_coll.bin");
    assert_eq!(
        hex(&Sha1Dc::digest(&m).unwrap()),
        "a56374e1cf4c3746499bc7c0acb39498ad2ee185"
    );
    let mut h = Sha1Dc::new();
    h.reduced_round = true;
    h.update(&m);
    assert_eq!(h.finalize(), Err(COLLISION));
}

/// The filter against the reference, compiled from source: every one of
/// its 111 conditions (93 one-line, 18 blocks) on its own, and the
/// reference's whole unmodified ubc_check, on 512 random expanded messages.
#[test]
fn the_filter_matches_the_reference() {
    let data = read("ubc.bin");
    assert_eq!(data.len(), 512 * 112 * 4);
    let words: Vec<u32> = data
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .collect();
    let mut s: u64 = 20261215;
    let mut next = || {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let (mut set, mut nonzero) = ([0u32; 111], 0);
    for (n, want) in words.chunks_exact(112).enumerate() {
        let mut w = [Wrapping(0u32); 80];
        for x in &mut w {
            *x = Wrapping(next() as u32);
        }
        let terms = tables::ubc_terms(&w);
        for (i, (got, want)) in terms.iter().zip(want).enumerate() {
            assert_eq!(got, want, "message {n}, condition {i}");
            // Count each condition's outcomes: it must have both passed
            // and failed somewhere for this to have tested it.
            set[i] += u32::from(*got == u32::MAX);
        }
        let mask = tables::ubc_check(&w);
        assert_eq!(mask, want[111], "message {n}, the whole filter");
        nonzero += usize::from(mask != 0);
    }
    for (i, passed) in set.iter().enumerate() {
        assert!(
            *passed > 0 && *passed < 512,
            "condition {i} passed {passed} times of 512"
        );
    }
    assert!(nonzero > 0);
}

/// The filter is what makes detection cheap: without it every block would
/// be recompressed 32 times. On a megabyte of ordinary input it lets
/// through a few vectors in a few percent of blocks (the reference's filter
/// passed something for 24 of the 512 random messages above).
#[test]
fn the_filter_spares_almost_every_block() {
    let mut s: u64 = 7;
    let data: Vec<u8> = (0..1 << 20)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 56) as u8
        })
        .collect();
    let mut h = Sha1Dc::new();
    h.update(&data);
    let blocks = data.len() / 64;
    std::println!("{} recompressions for {blocks} blocks", h.recompressions);
    assert!(
        h.recompressions * 10 < blocks,
        "{} for {blocks}",
        h.recompressions
    );
    assert!(h.finalize().is_ok());
}

/// The steps undo exactly: from the states saved at 58 and 65, the
/// recompression of an unchanged block gives back its input and output.
#[test]
fn recompression_of_an_unchanged_block_is_the_identity() {
    let mut w = [Wrapping(0u32); 80];
    for (t, x) in w.iter_mut().enumerate() {
        *x = Wrapping((t as u32).wrapping_mul(0x9E37_79B9) ^ 0x1234_5678);
    }
    let (out, s58, s65) = compress(&IV, &w);
    assert_eq!(recompress(58, &w, &s58), (IV, out));
    assert_eq!(recompress(65, &w, &s65), (IV, out));
}

/// Every disturbance vector is reached: the table holds the reference's
/// 32, each with its own mask bit and a recompression step of 58 or 65.
#[test]
fn the_vector_table_is_whole() {
    let mut bits = 0u64;
    for dv in &tables::DVS {
        assert!(dv.kind == 1 || dv.kind == 2);
        assert!(dv.step == 58 || dv.step == 65);
        assert!((43..=56).contains(&dv.k) && (dv.b == 0 || dv.b == 2));
        bits |= 1 << dv.bit;
    }
    assert_eq!(bits, u64::from(u32::MAX));
}
