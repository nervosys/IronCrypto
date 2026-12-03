//! The ANSI X9.63 key derivation function, as NIST SP 800-135 Rev. 1
//! section 4.1 specifies it.
//!
//! ```text
//! K_i = HASH(Z || Counter_i || SharedInfo),   Counter_i = i as a 32-bit
//!                                              big-endian integer, from 1
//! key = the first `out.len()` bytes of K_1 || K_2 || ...
//! ```
//!
//! `Z` is the shared secret, as the key agreement produced it (for ECDH, the
//! x-coordinate as a fixed-length octet string), and `SharedInfo` is whatever
//! the protocol binds in. Cryptographic Message Syntax uses it for ECDH key
//! agreement, with `SharedInfo` the DER of `ECC-CMS-SharedInfo` (RFC 5753
//! section 7.2), and for X25519 and X448 (RFC 8418 section 2.1).
//!
//! # Use
//!
//! Only where a protocol dictates it. New designs should use HKDF
//! ([`crate::hkdf`]), which extracts before it expands; this hashes `Z`
//! directly. Nothing binds the output length either, so a shorter key is a
//! prefix of a longer one under the same `SharedInfo` -- CMS puts the key
//! length in `SharedInfo` for that reason.
//!
//! ```
//! use ic_kdf::{x963, Sha2};
//!
//! # let z = [0x42u8; 32];            // the ECDH shared secret
//! # let shared_info = b"ECC-CMS-SharedInfo, DER";
//! let mut kek = [0u8; 32];           // an aes256-wrap key
//! x963::derive(Sha2::Sha256, &z, shared_info, &mut kek)?;
//! # Ok::<(), ic_core::Error>(())
//! ```

use crate::Sha2;
use ic_core::traits::internal::Digest;
use ic_core::{ensure, Result, Zeroize, Zeroizing};
use ic_hash::{Sha224, Sha256, Sha384, Sha512};

/// The longest digest any [`Sha2`] produces.
const MAX_HASH_LEN: usize = 64;

/// Derive `out.len()` bytes from the shared secret `z` and `shared_info`,
/// as SP 800-135 Rev. 1 section 4.1 defines the ANSI X9.63 KDF.
///
/// `out` may be any length from 1 to `hash.output_len() * (2^32 - 1)`
/// bytes, the most a 32-bit counter can number. `shared_info` may be
/// empty. Refuses an empty `z` or `out`, or a longer `out`, with
/// `InvalidLength`.
pub fn derive(hash: Sha2, z: &[u8], shared_info: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(!out.is_empty(), InvalidLength, "x9.63 kdf output");
    ensure!(!z.is_empty(), InvalidLength, "x9.63 kdf shared secret");
    // The counter runs from 1 and must not wrap: at most 2^32 - 1 blocks.
    let blocks = (out.len() as u64).div_ceil(hash.output_len() as u64);
    ensure!(
        blocks <= u64::from(u32::MAX),
        InvalidLength,
        "x9.63 kdf output longer than hashlen * (2^32 - 1)"
    );
    match hash {
        Sha2::Sha224 => expand::<Sha224>(z, shared_info, out),
        Sha2::Sha256 => expand::<Sha256>(z, shared_info, out),
        Sha2::Sha384 => expand::<Sha384>(z, shared_info, out),
        Sha2::Sha512 => expand::<Sha512>(z, shared_info, out),
    }
    Ok(())
}

/// The derivation over the digest `D`. The caller has bounded the number of
/// blocks below 2^32, so the counter cannot wrap.
fn expand<D: Digest>(z: &[u8], shared_info: &[u8], out: &mut [u8]) {
    let n = D::OUTPUT_LEN;
    debug_assert!(n <= MAX_HASH_LEN);
    // `Z`, absorbed once: the prefix of every block's input.
    let mut prefix = D::new();
    prefix.update(z);
    let mut block = Zeroizing::new([0u8; MAX_HASH_LEN]);
    for (i, chunk) in out.chunks_mut(n).enumerate() {
        let counter = (i as u32).wrapping_add(1);
        let mut h = prefix.clone();
        h.update(&counter.to_be_bytes());
        h.update(shared_info);
        let mut digest = h.finalize();
        block[..n].copy_from_slice(digest.as_ref());
        digest.as_mut().zeroize();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    // `prefix` holds Z; the SHA-2 states wipe themselves on drop, and
    // `block` is wiped as it drops.
}

/// The known-answer test: NIST CAVP's SP 800-135 ANS X9.63 vectors,
/// `ansx963_2001.rsp` (CAVS 12.0), `[SHA-256]` with a 128-bit SharedInfo
/// and 1024 bits of key data, COUNT = 0: four blocks. See `docs/FIPS.md`.
pub fn self_test() -> Result<()> {
    let mut z = [0u8; 24];
    ic_core::codec::hex_decode(b"22518b10e70f2a3f243810ae3254139efbee04aa57c7af7d", &mut z)?;
    let mut shared_info = [0u8; 16];
    ic_core::codec::hex_decode(b"75eef81aa3041e33b80971203d2c0c52", &mut shared_info)?;
    let mut want = [0u8; 128];
    ic_core::codec::hex_decode(
        b"c498af77161cc59f2962b9a713e2b215152d139766ce34a776df11866a69bf2e\
          52a13d9c7c6fc878c50c5ea0bc7b00e0da2447cfd874f6cf92f30d0097111485\
          500c90c3af8b487872d04685d14c8d1dc8d7fa08beb0ce0ababc11f0bd496269\
          142d43525a78e5bc79a17f59676a5706dc54d54d4d1f0bd7e386128ec26afc21",
        &mut want,
    )?;
    let mut got = Zeroizing::new([0u8; 128]);
    derive(Sha2::Sha256, &z, &shared_info, &mut got[..])?;
    ensure!(
        ic_core::ct::verify(&want, &got[..]),
        SelfTestFailed,
        "x963-kdf"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// The rule, transcribed from SP 800-135 section 4.1 over `ic_hash`
    /// directly, for each hash and a length that ends inside a block.
    #[test]
    fn matches_sp_800_135_section_4_1() {
        fn check<D: Digest>(hash: Sha2) {
            let z = [0x3cu8; 33];
            let info = b"shared info";
            let n = D::OUTPUT_LEN;
            let mut want = Vec::new();
            for counter in 1u32..=4 {
                let mut h = D::new();
                h.update(&z);
                h.update(&counter.to_be_bytes());
                h.update(info);
                want.extend_from_slice(h.finalize().as_ref());
            }
            want.truncate(3 * n + 7);
            let mut got = std::vec![0u8; 3 * n + 7];
            derive(hash, &z, info, &mut got).unwrap();
            assert_eq!(got, want, "{hash:?}");
        }
        check::<Sha224>(Sha2::Sha224);
        check::<Sha256>(Sha2::Sha256);
        check::<Sha384>(Sha2::Sha384);
        check::<Sha512>(Sha2::Sha512);
    }

    #[test]
    fn refuses_empty_inputs() {
        let kind = |r: Result<()>| r.unwrap_err().kind();
        let mut out = [0u8; 16];
        assert_eq!(
            kind(derive(Sha2::Sha256, b"", b"", &mut out)),
            ic_core::ErrorKind::InvalidLength
        );
        assert_eq!(
            kind(derive(Sha2::Sha256, b"z", b"", &mut [])),
            ic_core::ErrorKind::InvalidLength
        );
        // An empty SharedInfo is allowed: NIST's vectors have it.
        derive(Sha2::Sha256, b"z", b"", &mut out).unwrap();
    }

    #[test]
    fn self_test_passes() {
        self_test().unwrap();
    }
}
