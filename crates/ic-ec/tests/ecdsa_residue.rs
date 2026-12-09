//! What ECDSA signing leaves in dead stack once it returns: none of the
//! private key, the RFC 6979 nonce `k`, or any `K` or `V` that RFC 6979
//! section 3.2 derives on the way to it. Each of those, with the message,
//! gives the nonce, and one signature's nonce gives the private key.
//!
//! With `std`, signing scrubs the stack below it on return; without `std`
//! nothing does, so what a frame holds when it dies is what stays. This
//! paints the stack below the caller, signs, and fails on any eight-byte run
//! of a named value, as bytes, reversed (a little-endian word or limb), or
//! as the big-endian words of a SHA-2 message schedule, and for each `K` the
//! same of `K` XOR either HMAC pad (docs/CONSTANT_TIME.md, "Residue
//! follow-ups").
//!
//! Before 2026-12-07 the helper finished each HMAC by value and rekeyed with
//! `Mac::new`, whose returned state was copied, and the conversion of the
//! accepted candidate into Montgomery form kept the nonce's limbs in its
//! frame: without `std`, the last `V` was left on every curve here and, on
//! P-384's portable multiplication, the whole nonce. Which multiplication a
//! curve runs decides what overwrites those frames afterwards, so the curves
//! here include one that runs the portable multiplication on every CPU
//! (brainpoolP384r1, with the same HMAC-SHA-384 as P-384).
//!
//! Optimised builds only: an unoptimised build keeps temporaries of its own,
//! which is not what was measured.

#![cfg(all(not(miri), not(debug_assertions)))]

use ic_core::traits::{Digest, KeyAgreement, Mac, RandomSource, SignatureScheme};
use std::collections::HashSet;
use std::hint::black_box;

/// Bytes painted and read back below the probe: deeper than signing's
/// frames (21 KiB without `std`, on the portable P-384 multiplication).
const REGION: usize = 64 * 1024;
const PAINT: u8 = 0xA5;
const MESSAGE: &[u8] = b"ecdsa residue";

#[inline(never)]
fn paint() {
    let mut buf = [PAINT; REGION + 4096];
    black_box(&mut buf);
}

#[inline(never)]
fn here() -> usize {
    let marker = 0u8;
    black_box(&marker) as *const u8 as usize
}

#[inline(never)]
fn call(f: &mut dyn FnMut()) {
    f();
}

/// Paint, call `f`, and read back the `REGION` bytes below this frame.
#[inline(never)]
fn image(f: &mut dyn FnMut()) -> Vec<u8> {
    let mut out = vec![0u8; REGION];
    let top = here();
    paint();
    call(f);
    let base = top - REGION;
    for (i, o) in out.iter_mut().enumerate() {
        // SAFETY: the address lies in this thread's stack, below the current
        // frame and inside the `REGION + 4096` bytes `paint` wrote, so it is
        // mapped and readable; nothing else writes it while this runs.
        *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
    out
}

/// A curve's signature scheme, its key agreement (for the check of `k`
/// below), its HMAC and hash, and its order's width.
trait Case {
    type Sig: SignatureScheme;
    type Dh: KeyAgreement;
    type Hmac: Mac;
    type Hash: Digest;
    const NAME: &'static str;
    const QLEN: usize;
}

macro_rules! case {
    ($t:ident, $name:literal, $sig:ty, $dh:ty, $hmac:ty, $hash:ty, $qlen:literal) => {
        struct $t;
        impl Case for $t {
            type Sig = $sig;
            type Dh = $dh;
            type Hmac = $hmac;
            type Hash = $hash;
            const NAME: &'static str = $name;
            const QLEN: usize = $qlen;
        }
    };
}

case!(
    P256,
    "P-256",
    ic_ec::EcdsaP256Sha256,
    ic_ec::EcdhP256,
    ic_mac::HmacSha256,
    ic_hash::Sha256,
    256
);
case!(
    P384,
    "P-384",
    ic_ec::EcdsaP384Sha384,
    ic_ec::EcdhP384,
    ic_mac::HmacSha384,
    ic_hash::Sha384,
    384
);
case!(
    P521,
    "P-521",
    ic_ec::p521::EcdsaP521Sha512,
    ic_ec::p521::EcdhP521,
    ic_mac::HmacSha512,
    ic_hash::Sha512,
    521
);
#[cfg(not(ic_approved_only))]
case!(
    Bp384,
    "brainpoolP384r1",
    ic_ec::EcdsaBrainpoolP384r1Sha384,
    ic_ec::EcdhBrainpoolP384r1,
    ic_mac::HmacSha384,
    ic_hash::Sha384,
    384
);

fn hmac<C: Case>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = C::Hmac::new(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().unwrap().as_ref().to_vec()
}

/// The leftmost `qlen` bits of `t`, as `rlen` bytes (RFC 6979 section
/// 2.3.2, then 2.3.3).
fn bits2int(t: &[u8], qlen: usize) -> Vec<u8> {
    let rlen = qlen.div_ceil(8);
    let shift = (8 * t.len()).saturating_sub(qlen);
    let mut out = vec![0u8; rlen];
    // `t >> shift`, its low `rlen` bytes.
    let (bytes, bits) = (shift / 8, shift % 8);
    let kept = &t[..t.len() - bytes];
    for (i, o) in out.iter_mut().rev().enumerate() {
        let at = kept.len() as isize - 1 - i as isize;
        let lo = if at >= 0 { kept[at as usize] } else { 0 };
        let hi = if at >= 1 { kept[at as usize - 1] } else { 0 };
        *o = if bits == 0 {
            lo
        } else {
            (lo >> bits) | (hi << (8 - bits))
        };
    }
    out
}

/// RFC 6979 section 3.2, transcribed from the specification: the first
/// candidate's `K`s and `V`s and the nonce. `h1` is taken to be below the
/// order and the first candidate to be in range, which the caller's check
/// of `r` confirms.
fn rfc6979<C: Case>(d: &[u8]) -> Vec<(String, Vec<u8>)> {
    let h1 = C::Hash::digest(MESSAGE).unwrap();
    let h1 = h1.as_ref();
    let rlen = C::QLEN.div_ceil(8);
    // bits2octets(h1): on every curve here the hash is as wide as the order
    // or narrower, and taken to be below it, so this is h1 widened to
    // `rlen` bytes.
    let mut h1o = vec![0u8; rlen - h1.len()];
    h1o.extend_from_slice(h1);
    let hlen = C::Hmac::TAG_LEN;
    let mut v = vec![1u8; hlen];
    let mut k = vec![0u8; hlen];
    let mut out = vec![("d".to_string(), d.to_vec())];
    for (step, byte) in [0u8, 1].into_iter().enumerate() {
        k = hmac::<C>(&k, &[&v, &[byte], d, &h1o]);
        out.push((format!("K{}", step + 1), k.clone()));
        v = hmac::<C>(&k, &[&v]);
        out.push((format!("V{}", step + 1), v.clone()));
    }
    let mut t = Vec::new();
    while 8 * t.len() < C::QLEN {
        v = hmac::<C>(&k, &[&v]);
        out.push((format!("V{}", out.len() / 2 + 1), v.clone()));
        t.extend_from_slice(&v);
    }
    out.push(("k".to_string(), bits2int(&t, C::QLEN)));
    out
}

/// Every form of `value` searched for: as bytes, reversed, and as four- and
/// eight-byte words each reversed; and, for a key, the same of it XOR each
/// HMAC pad.
fn forms(name: &str, value: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut bases = vec![(name.to_string(), value.to_vec())];
    if name.starts_with('K') {
        for pad in [0x36u8, 0x5c] {
            let x = value.iter().map(|b| b ^ pad).collect();
            bases.push((format!("{name}^{pad:#x}"), x));
        }
    }
    let mut out = Vec::new();
    for (n, b) in bases {
        out.push((format!("{n} reversed"), b.iter().rev().copied().collect()));
        for w in [4usize, 8] {
            let words = b.chunks(w).flat_map(|c| c.iter().rev().copied()).collect();
            out.push((format!("{n} as {w}-byte words"), words));
        }
        out.push((n, b));
    }
    out
}

/// The named values any eight-byte run of which, in any form, is in `img`.
/// Runs of fewer than four distinct bytes are skipped: a 66-byte P-521
/// value's leading zeros match anything.
fn found(img: &[u8], secrets: &[(String, Vec<u8>)]) -> Vec<String> {
    let runs: HashSet<&[u8]> = img.windows(8).collect();
    let mut hits = Vec::new();
    for (name, value) in secrets {
        for (form, bytes) in forms(name, value) {
            let hit = bytes.windows(8).any(|run| {
                let mut distinct = run.to_vec();
                distinct.sort_unstable();
                distinct.dedup();
                distinct.len() >= 4 && runs.contains(run)
            });
            if hit {
                hits.push(form);
            }
        }
    }
    hits
}

fn key<C: Case>(fill: u8) -> Vec<u8> {
    let len = C::Sig::PRIVATE_KEY_LEN;
    let mut d: Vec<u8> = (0..len)
        .map(|i| fill ^ (i as u8).wrapping_mul(29))
        .collect();
    // Below the order on every curve here.
    d[0] &= 0x7f;
    if C::QLEN % 8 != 0 {
        d[0] &= 0x01;
    }
    d
}

fn check<C: Case>(failures: &mut Vec<String>) {
    for fill in [0x3c, 0xd2] {
        let d = key::<C>(fill);
        let secrets = rfc6979::<C>(&d);
        // The transcription is checked against the rule, not a constant:
        // r is the x coordinate of kG, which is the public key of k.
        let mut sig = vec![0u8; C::Sig::SIGNATURE_LEN];
        C::Sig::sign(&d, MESSAGE, &mut sig).unwrap();
        let k = &secrets.last().unwrap().1;
        let mut kg = vec![0u8; C::Dh::PUBLIC_KEY_LEN];
        C::Dh::public_key(k, &mut kg).unwrap();
        let n = C::Sig::SIGNATURE_LEN / 2;
        assert_eq!(
            &kg[1..1 + n],
            &sig[..n],
            "{}: RFC 6979 transcription disagrees with the signature",
            C::NAME
        );

        let img = image(&mut || {
            C::Sig::sign(black_box(&d), MESSAGE, &mut sig).unwrap();
        });
        let hits = found(&img, &secrets);
        if !hits.is_empty() {
            failures.push(format!("{}, key {fill:#x}: {hits:?}", C::NAME));
        }
    }
}

#[test]
fn signing_leaves_no_key_nonce_or_rfc6979_state() {
    // A thread of its own, so that the stack is deep enough whatever the
    // test runner's default, and nothing else runs on it.
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(|| {
            let mut failures = Vec::new();
            check::<P256>(&mut failures);
            check::<P384>(&mut failures);
            check::<P521>(&mut failures);
            #[cfg(not(ic_approved_only))]
            check::<Bp384>(&mut failures);
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}

struct TwoDrawRng<'a> {
    rejected: &'a [u8],
    accepted: &'a [u8],
    step: usize,
}

impl RandomSource for TwoDrawRng<'_> {
    fn fill(&mut self, out: &mut [u8]) -> ic_core::Result<()> {
        let src = if self.step == 0 {
            self.rejected
        } else {
            self.accepted
        };
        self.step += 1;
        out.copy_from_slice(src);
        Ok(())
    }
}

/// Build an out-of-range (`>= n`) candidate with distinct bytes so an 8-byte
/// residue check can tell if a rejected candidate survived on the stack.
fn rejected_candidate(len: usize, fill: u8) -> Vec<u8> {
    let mut c: Vec<u8> = (0..len)
        .map(|i| fill ^ (i as u8).wrapping_mul(37))
        .collect();
    // P-256 order starts with 0xffff_ffff_0000_0000..., P-384 starts with
    // 24 bytes of 0xff, P-521 starts with 0x01 followed by 32 bytes of 0xff
    // and then 0xfa; setting bytes `0..len/2 + 2` to 0xff exceeds n on all
    // three curves (even after P-521 masks byte 0 to 0x01), while the lower
    // half keeps distinct non-repeating bytes.
    let top = (len / 2 + 2).min(len);
    for b in &mut c[..top] {
        *b = 0xff;
    }
    c
}

fn check_generate(
    name: &str,
    sk_len: usize,
    pk_len: usize,
    qlen: usize,
    mut gen_fn: impl FnMut(&mut dyn RandomSource, &mut [u8], &mut [u8]),
    failures: &mut Vec<String>,
) {
    for fill in [0x3c, 0xd2] {
        let mut accepted: Vec<u8> = (0..sk_len)
            .map(|i| fill ^ (i as u8).wrapping_mul(29))
            .collect();
        accepted[0] &= 0x7f;
        if qlen % 8 != 0 {
            accepted[0] &= 0x01;
        }
        let rejected = rejected_candidate(sk_len, fill ^ 0x55);
        let mut sk = vec![0u8; sk_len];
        let mut pk = vec![0u8; pk_len];

        // Warm any generator table first.
        {
            let mut rng = TwoDrawRng {
                rejected: &rejected,
                accepted: &accepted,
                step: 0,
            };
            gen_fn(&mut rng, &mut sk, &mut pk);
            assert_eq!(rng.step, 2, "{name}: rejected draw must be rejected");
            assert_eq!(sk, accepted, "{name}: accepted draw mismatch");
        }

        let img = image(&mut || {
            let mut rng = TwoDrawRng {
                rejected: black_box(&rejected),
                accepted: black_box(&accepted),
                step: 0,
            };
            gen_fn(&mut rng, &mut sk, &mut pk);
            black_box((&sk, &pk));
        });
        let secrets = vec![
            ("accepted_d".to_string(), accepted),
            ("rejected_cand".to_string(), rejected),
        ];
        let hits = found(&img, &secrets);
        if !hits.is_empty() {
            failures.push(format!("{name}, fill {fill:#x}: {hits:?}"));
        }
    }
}

#[test]
fn generate_leaves_no_key_or_rejected_candidate() {
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(|| {
            let mut failures = Vec::new();
            check_generate(
                "EcdhP256::generate",
                32,
                65,
                256,
                |rng, sk, pk| ic_ec::EcdhP256::generate(rng, sk, pk).unwrap(),
                &mut failures,
            );
            check_generate(
                "EcdhP384::generate",
                48,
                97,
                384,
                |rng, sk, pk| ic_ec::EcdhP384::generate(rng, sk, pk).unwrap(),
                &mut failures,
            );
            check_generate(
                "EcdhP521::generate",
                66,
                133,
                521,
                |rng, sk, pk| ic_ec::p521::EcdhP521::generate(rng, sk, pk).unwrap(),
                &mut failures,
            );
            check_generate(
                "EcdsaP256Sha256::generate",
                32,
                65,
                256,
                |rng, sk, pk| ic_ec::EcdsaP256Sha256::generate(rng, sk, pk).unwrap(),
                &mut failures,
            );
            check_generate(
                "EcdsaP384Sha384::generate",
                48,
                97,
                384,
                |rng, sk, pk| ic_ec::EcdsaP384Sha384::generate(rng, sk, pk).unwrap(),
                &mut failures,
            );
            check_generate(
                "EcdsaP521Sha512::generate",
                66,
                133,
                521,
                |rng, sk, pk| ic_ec::p521::EcdsaP521Sha512::generate(rng, sk, pk).unwrap(),
                &mut failures,
            );
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}
