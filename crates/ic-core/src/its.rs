//! Experimental information-theoretic services for offline-provisioned peers.
//!
//! Treat page books as key material. The caller must provide independent
//! physical randomness, secure distribution and a trusted counter outside the
//! rollback domain. See docs/RESILIENCE.md for the assumptions and wire format.
//! No public raw pad or reusable MAC interface is provided.

use crate::{ct, ensure, module, traits::SelfTest, Result, Zeroize, Zeroizing};

mod channel;
pub use channel::{
    Binding, Book, Counter, Direction, Endpoint, Frame, Identity, Role, PAGE_OVERHEAD,
};

/// Source identification and conditional min-entropy claim for one batch.
/// A caller's claim, never an entropy estimate made by this library.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evidence {
    /// Nonzero identifier of the physical source and its assessment.
    pub source: u64,
    /// Non-repeating batch number within this source.
    pub batch: u64,
    /// Lower bound in bits, conditioned on adversary side information.
    pub min_bits: u64,
}

impl Evidence {
    /// The evidence for a book extracted in several batches, from the records
    /// of those batches: what [`Book::mount`] takes.
    ///
    /// A book is too large to extract at once, and [`extract`] requires of
    /// each batch at least `8 * N + 256` bits for its `N` bytes of output, so
    /// the batches' bounds added together cover the `8 * len + 256` bits a
    /// book of `len` bytes needs. Adding them assumes what each record already
    /// claims: that the batches are independent given the adversary's side
    /// information.
    ///
    /// The batches must come from one source, in strictly increasing batch
    /// order, so that no batch is counted twice. The result names that source
    /// and the first batch. Refused with `EntropyFailure` otherwise, and for
    /// no batches or a total that overflows.
    pub fn combine(batches: &[Evidence]) -> Result<Evidence> {
        let (first, rest) = batches
            .split_first()
            .ok_or(crate::err!(EntropyFailure, "no batches"))?;
        ensure!(
            first.source != 0 && first.batch != 0,
            EntropyFailure,
            "missing provenance"
        );
        let mut total = first.min_bits;
        let mut last = first.batch;
        for b in rest {
            ensure!(
                b.source == first.source && b.batch > last,
                EntropyFailure,
                "batches from another source, repeated or out of order"
            );
            last = b.batch;
            total = total
                .checked_add(b.min_bits)
                .ok_or(crate::err!(EntropyFailure, "entropy total overflows"))?;
        }
        Ok(Evidence {
            source: first.source,
            batch: first.batch,
            min_bits: total,
        })
    }
}

/// Binary Toeplitz universal hashing (input bits and seed bits, MSB first).
/// Row r, column c uses seed bit (input_bits - 1 - c + r). The padded
/// last seed bit is ignored. No input bit selects a branch or address.
fn matrix(parts: &[&[u8]], seed: &[u8], out: &mut [u8]) {
    out.fill(0);
    for (i, byte) in parts.iter().rev().flat_map(|p| p.iter().rev()).enumerate() {
        for bit in 0..8 {
            let mask = 0u8.wrapping_sub((byte >> bit) & 1);
            for (j, x) in out.iter_mut().enumerate() {
                let w = u16::from_be_bytes([seed[i + j], seed[i + j + 1]]);
                *x ^= ((w << bit) >> 8) as u8 & mask;
            }
        }
    }
}

/// Strong seeded extractor. Supply a fresh independent uniform public seed of
/// input.len() + N bytes. The last seed bit is unused. The source assessment
/// must justify at least 8*N + 256 bits of conditional min-entropy.
/// The input is wiped on success and failure. No seed expansion is performed.
pub fn extract<const N: usize>(
    input: &mut [u8],
    seed: &[u8],
    evidence: Evidence,
    out: &mut Zeroizing<[u8; N]>,
) -> Result<()> {
    out.zeroize();
    let result = (|| {
        module::emergency_operational()?;
        ensure!(
            N != 0 && input.len().checked_add(N) == Some(seed.len()),
            InvalidLength,
            "Toeplitz input or seed length"
        );
        ensure!(
            evidence.source != 0
                && evidence.batch != 0
                && evidence.min_bits <= (input.len() as u64).saturating_mul(8)
                && evidence.min_bits >= (N as u64).saturating_mul(8).saturating_add(256),
            EntropyFailure,
            "missing provenance or insufficient conditional entropy"
        );
        matrix(&[input], seed, &mut out[..]);
        Ok(())
    })();
    input.zeroize();
    result
}

// The key is exactly input.len() + 32 bytes. Its last 16 bytes are an
// independent uniform mask. Fixed input length per page is essential.
fn authenticate(header: &[u8], body: &[u8], key: &[u8], tag: &mut [u8; 16]) {
    let (seed, mask) = key.split_at(key.len() - 16);
    matrix(&[header, body], seed, tag);
    xor(tag, mask);
}

fn xor(buf: &mut [u8], pad: &[u8]) {
    for (x, y) in buf.iter_mut().zip(pad) {
        *x ^= y;
    }
}

/// Self-test for the pad component of a book.
pub struct OneTimePad;
impl SelfTest for OneTimePad {
    fn self_test() -> Result<()> {
        // Complement identity, followed by involution. Public test bytes.
        let mut buf = [0x56, 0x00, 0xff];
        let original = buf;
        xor(&mut buf, &[0xff; 3]);
        ensure!(
            ct::verify(&buf, &original.map(|x| !x)),
            SelfTestFailed,
            "pad complement"
        );
        xor(&mut buf, &[0xff; 3]);
        ensure!(ct::verify(&buf, &original), SelfTestFailed, "pad inverse");
        Ok(())
    }
}

/// Self-test for the one-time affine Toeplitz authenticator.
pub struct WegmanCarter;
impl SelfTest for WegmanCarter {
    fn self_test() -> Result<()> {
        // One diagonal set: a 128 by 128 identity followed by an affine mask.
        let key = core::array::from_fn::<_, 48, _>(|i| match i {
            15 => 1,
            32.. => 0xa5,
            _ => 0,
        });
        let input = core::array::from_fn::<_, 16, _>(|i| i as u8);
        let mut tag = [0; 16];
        authenticate(&input[..5], &input[5..], &key, &mut tag);
        ensure!(
            ct::verify(&tag, &input.map(|x| x ^ 0xa5)),
            SelfTestFailed,
            "affine Toeplitz"
        );
        Ok(())
    }
}

/// Self-test for seeded extraction by a binary Toeplitz matrix.
pub struct Toeplitz;
impl SelfTest for Toeplitz {
    fn self_test() -> Result<()> {
        // Select the last input column (the first eight seed bits).
        let mut source = [0; 33];
        source[32] = 1;
        let mut seed = [0; 34];
        seed[0] = 0xab;
        let mut out = Zeroizing::new([0]);
        extract(
            &mut source,
            &seed,
            Evidence {
                source: 1,
                batch: 1,
                min_bits: 264,
            },
            &mut out,
        )?;
        ensure!(
            ct::verify(&out[..], &seed[..1]),
            SelfTestFailed,
            "Toeplitz projection"
        );
        Ok(())
    }
}
