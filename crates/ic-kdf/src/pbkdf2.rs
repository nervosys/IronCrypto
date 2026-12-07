//! SP 800-132 / RFC 8018 PBKDF2.

use ic_core::traits::internal::Mac;
use ic_core::{ensure, Result, Zeroize};

/// The largest MAC output any supported instantiation produces.
const MAX_TAG_LEN: usize = 64;

/// Advice on an iteration count, for agents choosing parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IterationVerdict {
    /// At or above the modern recommendation.
    Recommended,
    /// Above the SP 800-132 floor but below current practice.
    Weak,
    /// Below the SP 800-132 minimum of 1 000; rejected outright.
    Unacceptable,
}

/// Classify an iteration count without performing any derivation.
///
/// Exposed as an ontology precondition so an agent can validate parameters
/// before spending the work, and so a reviewer can see the threshold the
/// library actually enforces.
pub const fn check_iterations(iterations: u32) -> IterationVerdict {
    if iterations < 1_000 {
        IterationVerdict::Unacceptable
    } else if iterations < crate::PBKDF2_MIN_RECOMMENDED_ITERATIONS {
        IterationVerdict::Weak
    } else {
        IterationVerdict::Recommended
    }
}

/// Derive `out.len()` bytes from `password` and `salt`.
///
/// Rejects iteration counts below the SP 800-132 minimum of 1 000 and salts
/// shorter than the 128-bit minimum, so a misconfigured caller fails loudly
/// rather than producing a weak key.
pub fn pbkdf2<M: Mac>(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        !matches!(check_iterations(iterations), IterationVerdict::Unacceptable),
        InvalidParameter,
        "pbkdf2 iterations below the SP 800-132 minimum of 1000"
    );
    ensure!(
        salt.len() >= 16,
        InvalidParameter,
        "pbkdf2 salt must be >= 128 bits"
    );
    derive::<M>(password, salt, iterations, out)
}

/// PBKDF2 itself, without the password-storage policy above.
///
/// scrypt runs PBKDF2 with one iteration, by definition, around its
/// memory-hard core, and over whatever salt it is given; RFC 7914's own
/// vectors use an empty one. That is PBKDF2 as a key-expansion step, not as
/// a password hash, so the floor on iterations and salt does not apply.
pub(crate) fn derive<M: Mac>(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<()> {
    ensure!(iterations >= 1, InvalidParameter, "pbkdf2 iterations");
    ensure!(!out.is_empty(), InvalidLength, "pbkdf2 output");
    ensure!(
        M::TAG_LEN <= MAX_TAG_LEN,
        InvalidParameter,
        "mac tag too wide"
    );

    // The PRF is keyed once, and every application of it starts from a clone.
    // PBKDF2 applies one PRF under one key, the password, so a clone is the
    // same MAC as keying it again; for HMAC, keying again is two compressions
    // of the padded key on every iteration, which had made this twice the
    // work it is. A clone holds the key's state exactly as `keyed` does, and
    // is dropped as each fresh `M::new(password)` was.
    //
    // Keyed in place, here, and wiped when it drops: `new` returned the keyed
    // states by value, leaving a copy of the padded password in a dead frame
    // (docs/CONSTANT_TIME.md, "Keyed in place").
    let mut keyed_slot = None;
    let keyed = &*M::new_in(&mut keyed_slot, password)?;
    let mut u = [0u8; MAX_TAG_LEN];
    let mut acc = [0u8; MAX_TAG_LEN];

    // PBKDF2-HMAC-SHA256, what password storage under SP 800-132 runs at
    // hundreds of thousands of iterations, iterates on SHA-NI without the
    // clone, buffering and wipes of the loop below; see
    // `ic_hash::pbkdf2_hmac_sha256_iterate`. It is chosen by the PRF's
    // ontology identifier, which names the function: whatever type carries
    // that identifier computes HMAC-SHA256, and so does this. Keyed once
    // more, as the concrete type; that is two compressions a call.
    let mut sha256_slot = None;
    let sha256 =
        if M::ID == <ic_mac::HmacSha256 as ic_core::traits::Algorithm>::ID && M::TAG_LEN == 32 {
            Some(&*<ic_mac::HmacSha256 as Mac>::new_in(
                &mut sha256_slot,
                password,
            )?)
        } else {
            None
        };

    for (block_index, chunk) in out.chunks_mut(M::TAG_LEN).enumerate() {
        let counter = (block_index as u32)
            .checked_add(1)
            .ok_or(ic_core::err!(CounterExhausted, "pbkdf2 block counter"))?;

        // U_1 = PRF(password, salt || INT_BE(i))
        let mut m = keyed.clone();
        m.update(salt);
        m.update(&counter.to_be_bytes());
        let t = m.finalize();
        u[..M::TAG_LEN].copy_from_slice(t.as_ref());
        acc[..M::TAG_LEN].copy_from_slice(t.as_ref());

        // U_j = PRF(password, U_{j-1}); accumulate the XOR of every U_j.
        let mut rest = iterations - 1;
        if let (Some(fast), Some(u32), Some(acc32)) = (
            &sha256,
            u.first_chunk_mut::<32>(),
            acc.first_chunk_mut::<32>(),
        ) {
            if fast.pbkdf2_iterate(u32, acc32, rest) {
                rest = 0;
            }
        }
        for _ in 0..rest {
            let mut m = keyed.clone();
            m.update(&u[..M::TAG_LEN]);
            let t = m.finalize();
            u[..M::TAG_LEN].copy_from_slice(t.as_ref());
            for j in 0..M::TAG_LEN {
                acc[j] ^= u[j];
            }
        }
        chunk.copy_from_slice(&acc[..chunk.len()]);
    }

    u.zeroize();
    acc.zeroize();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::codec::hex;
    use ic_mac::{HmacSha256, HmacSha512};
    use std::{vec, vec::Vec};

    /// The defining property of PBKDF2: each output block is the XOR chain of
    /// the PRF iterations. Reconstructing it from HMAC directly checks the
    /// construction rather than pinning an opaque constant.
    ///
    /// RFC 6070's published vectors are HMAC-SHA1 only, which this library
    /// deliberately does not implement.
    #[test]
    fn matches_the_prf_xor_chain() {
        let salt = b"0123456789abcdef";
        let mut out = [0u8; 32];
        pbkdf2::<HmacSha256>(b"pw", salt, 1_000, &mut out).unwrap();

        let mut first = HmacSha256::new(b"pw").unwrap();
        first.update(salt);
        first.update(&1u32.to_be_bytes());
        let mut u = first.finalize();
        let mut acc = u;
        for _ in 1..1_000 {
            u = HmacSha256::mac(b"pw", u.as_ref()).unwrap();
            for j in 0..32 {
                acc[j] ^= u[j];
            }
        }
        assert_eq!(hex(&out), hex(acc.as_ref()));
    }

    /// RFC 8018 section 5.2, transcribed from HMAC's one-shot tags, against
    /// `derive` over random passwords -- some longer than a block, so hashed
    /// first -- salts, iteration counts and output lengths. With SHA-NI,
    /// `derive` iterates through `pbkdf2_hmac_sha256_iterate`; this holds
    /// that path to the definition.
    #[test]
    fn sha256_iterations_match_the_definition() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..60 {
            let password: Vec<u8> = (0..next() % 150).map(|_| next() as u8).collect();
            let salt: Vec<u8> = (0..next() % 40).map(|_| next() as u8).collect();
            let iterations = 1 + (next() % 40) as u32;
            let mut out = vec![0u8; 1 + (next() % 100) as usize];
            derive::<HmacSha256>(&password, &salt, iterations, &mut out).unwrap();

            let mut want = Vec::new();
            for block in 1..=out.len().div_ceil(32) as u32 {
                let mut first = salt.clone();
                first.extend_from_slice(&block.to_be_bytes());
                let mut u = HmacSha256::mac(&password, &first).unwrap();
                let mut acc = u;
                for _ in 1..iterations {
                    u = HmacSha256::mac(&password, u.as_ref()).unwrap();
                    for (a, b) in acc.iter_mut().zip(u.iter()) {
                        *a ^= b;
                    }
                }
                want.extend_from_slice(acc.as_ref());
            }
            assert_eq!(
                hex(&out),
                hex(&want[..out.len()]),
                "{iterations} iterations"
            );
        }
    }

    /// RFC 8018 section 5.2 again, for the PRFs `pbkdf2` offers beyond
    /// SHA-256: each output block is the XOR chain of PRF applications,
    /// transcribed from the MAC's one-shot tags and held against `derive`
    /// over random passwords (some longer than the block), salts, iteration
    /// counts and output lengths, including lengths that end mid-block and
    /// cross into a third. Wycheproof has no PBKDF2 file for SHA-512/224 or
    /// SHA-512/256, so this is what covers them beyond their self-tests.
    #[test]
    fn the_other_prfs_match_the_definition() {
        fn check<M: Mac>() {
            let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ M::TAG_LEN as u64;
            let mut next = move || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };
            for _ in 0..40 {
                let password: Vec<u8> = (0..next() % 200).map(|_| next() as u8).collect();
                let salt: Vec<u8> = (0..next() % 40).map(|_| next() as u8).collect();
                let iterations = 1 + (next() % 30) as u32;
                let mut out = vec![0u8; 1 + (next() % (3 * M::TAG_LEN as u64)) as usize];
                derive::<M>(&password, &salt, iterations, &mut out).unwrap();

                let mut want = Vec::new();
                for block in 1..=out.len().div_ceil(M::TAG_LEN) as u32 {
                    let mut first = salt.clone();
                    first.extend_from_slice(&block.to_be_bytes());
                    let mut u = M::mac(&password, &first).unwrap();
                    let mut acc = u.as_ref().to_vec();
                    for _ in 1..iterations {
                        u = M::mac(&password, u.as_ref()).unwrap();
                        for (a, b) in acc.iter_mut().zip(u.as_ref()) {
                            *a ^= b;
                        }
                    }
                    want.extend_from_slice(&acc);
                }
                assert_eq!(
                    hex(&out),
                    hex(&want[..out.len()]),
                    "{} {iterations} iterations",
                    M::ID
                );
            }
        }
        check::<ic_mac::HmacSha224>();
        check::<ic_mac::HmacSha384>();
        check::<ic_mac::HmacSha512_224>();
        check::<ic_mac::HmacSha512_256>();
    }

    /// The new PRFs sit under the same password-storage floors as the old:
    /// 1000 iterations and a 16-byte salt, through the same function.
    #[test]
    fn the_other_prfs_keep_the_floors() {
        fn refuses<M: Mac>() {
            let mut out = [0u8; 32];
            assert!(pbkdf2::<M>(b"pw", b"0123456789abcdef", 999, &mut out).is_err());
            assert!(pbkdf2::<M>(b"pw", b"short", 100_000, &mut out).is_err());
            assert!(pbkdf2::<M>(b"pw", b"0123456789abcdef", 1_000, &mut out).is_ok());
        }
        refuses::<ic_mac::HmacSha224>();
        refuses::<ic_mac::HmacSha384>();
        refuses::<ic_mac::HmacSha512_224>();
        refuses::<ic_mac::HmacSha512_256>();
    }

    #[test]
    fn is_deterministic() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        pbkdf2::<HmacSha256>(b"passwd", b"salt-at-least-16", 1_000, &mut a).unwrap();
        pbkdf2::<HmacSha256>(b"passwd", b"salt-at-least-16", 1_000, &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn iteration_count_changes_the_key() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        pbkdf2::<HmacSha256>(b"pw", b"0123456789abcdef", 1_000, &mut a).unwrap();
        pbkdf2::<HmacSha256>(b"pw", b"0123456789abcdef", 2_000, &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn output_longer_than_one_block() {
        let mut out = [0u8; 100];
        pbkdf2::<HmacSha256>(b"pw", b"0123456789abcdef", 1_000, &mut out).unwrap();
        // A repeated 32-byte pattern would mean the block counter never reaches
        // the PRF.
        assert_ne!(&out[..32], &out[32..64]);
    }

    #[test]
    fn sha512_instantiation_differs() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        pbkdf2::<HmacSha256>(b"pw", b"0123456789abcdef", 1_000, &mut a).unwrap();
        pbkdf2::<HmacSha512>(b"pw", b"0123456789abcdef", 1_000, &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_weak_parameters() {
        let mut out = [0u8; 32];
        assert!(pbkdf2::<HmacSha256>(b"pw", b"0123456789abcdef", 999, &mut out).is_err());
        assert!(pbkdf2::<HmacSha256>(b"pw", b"short", 100_000, &mut out).is_err());
        assert!(pbkdf2::<HmacSha256>(b"pw", b"0123456789abcdef", 1_000, &mut []).is_err());
    }

    #[test]
    fn iteration_verdicts() {
        assert_eq!(check_iterations(999), IterationVerdict::Unacceptable);
        assert_eq!(check_iterations(1_000), IterationVerdict::Weak);
        assert_eq!(check_iterations(600_000), IterationVerdict::Recommended);
    }
}
