//! SHA-1 with collision detection, for reading data already named by SHA-1.
//!
//! SHA-1 is broken: identical-prefix collisions (SHAttered, 2017) and
//! chosen-prefix collisions (SHA-1 is a Shambles, 2020) have been computed.
//! It is here for one job, which no other hash can do: checking data that
//! something else already names by its SHA-1, such as a Git object in a
//! SHA-1 repository. Do not choose it for anything new. It does not
//! implement [`ic_core::traits::Digest`], so it cannot be put into HMAC,
//! HKDF or a signature by accident.
//!
//! What makes it fit for that job is the detection, from Marc Stevens and
//! Dan Shumow, "Speeding up detection of SHA-1 collision attacks using
//! unavoidable attack conditions" (USENIX Security 2017), and their
//! reference code, sha1collisiondetection, which Git has used since 2.13.
//! The detector uses the 32 disturbance vectors from the reference.
//! For each block, a filter of necessary bit conditions
//! (`ubc_check`) names the vectors this block could
//! belong to. For each of those, the hash computes the block that would
//! pair with this one under that vector, from the state it saved at step 58
//! or 65, and asks whether the pair collides. If one does, the input is half
//! of a collision attack and [`Sha1Dc::finalize`] refuses it instead of
//! returning a digest. For any other input the digest is plain SHA-1
//! (FIPS 180-4).
//!
//! The filter and the vectors are generated from the reference's
//! `ubc_check.c` by `scripts/gen-sha1dc.py`. The tests check every filter
//! condition, and the whole filter, against the reference compiled from
//! source, and check that both published collisions are refused.
//!
//! Not constant time in the input: the filter and the checks branch on the
//! message. SHA-1 here reads public data; hash no secret with it.

use core::num::Wrapping;

use ic_core::{Error, ErrorKind, Result};

mod tables;

const IV: [u32; 5] = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

/// The input is part of a SHA-1 collision attack. Refused rather than
/// hashed, as Git refuses it.
pub const COLLISION: Error = Error::new(
    ErrorKind::AuthenticationFailed,
    "sha-1: the input is part of a collision attack",
);

/// Streaming SHA-1 with collision detection. See the [module](self).
///
/// ```
/// use ic_hash::Sha1Dc;
///
/// let d = Sha1Dc::digest(b"abc")?;
/// assert_eq!(
///     ic_core::codec::hex(&d),
///     "a9993e364706816aba3e25717850c26c9cd0d89d"
/// );
/// # Ok::<(), ic_core::Error>(())
/// ```
#[derive(Clone)]
pub struct Sha1Dc {
    ihv: [u32; 5],
    buf: [u8; 64],
    used: usize,
    total: u64,
    collision: bool,
    /// Also count a collision of the reduced-step function the reference's
    /// test file holds: the reconstructed block pair need only share an
    /// input. Tests only.
    #[cfg(test)]
    reduced_round: bool,
    /// Blocks recompressed so far, to show the filter doing its work. Tests
    /// only.
    #[cfg(test)]
    recompressions: usize,
}

impl Default for Sha1Dc {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1Dc {
    /// Output length in bytes.
    pub const OUTPUT_LEN: usize = 20;

    /// A fresh hash.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ihv: IV,
            buf: [0; 64],
            used: 0,
            total: 0,
            collision: false,
            #[cfg(test)]
            reduced_round: false,
            #[cfg(test)]
            recompressions: 0,
        }
    }

    /// Absorb `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.used > 0 {
            let take = (64 - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used < 64 {
                return;
            }
            let block = self.buf;
            self.process(&block);
            self.used = 0;
        }
        let mut blocks = data.chunks_exact(64);
        for block in &mut blocks {
            let mut b = [0u8; 64];
            b.copy_from_slice(block);
            self.process(&b);
        }
        let rest = blocks.remainder();
        self.buf[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
    }

    /// Whether a block absorbed so far was half of a collision attack. Once
    /// true, [`finalize`](Self::finalize) refuses.
    #[must_use]
    pub fn collision_detected(&self) -> bool {
        self.collision
    }

    /// The SHA-1 digest of everything absorbed, or [`COLLISION`] if any of
    /// it was part of a collision attack. Refuses with `ModuleErrorState`
    /// once the module has failed.
    pub fn finalize(mut self) -> Result<[u8; 20]> {
        ic_core::module::operational()?;
        let bits = self.total.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let zeros = (55usize.wrapping_sub(self.used)) % 64;
        let n = 1 + zeros;
        pad[n..n + 8].copy_from_slice(&bits.to_be_bytes());
        let total = self.total;
        self.update(&pad[..n + 8]);
        self.total = total;
        debug_assert_eq!(self.used, 0);
        if self.collision {
            return Err(COLLISION);
        }
        let mut out = [0u8; 20];
        for (o, h) in out.chunks_exact_mut(4).zip(self.ihv) {
            o.copy_from_slice(&h.to_be_bytes());
        }
        Ok(out)
    }

    /// One-shot: the digest of `data`, or [`COLLISION`].
    pub fn digest(data: &[u8]) -> Result<[u8; 20]> {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    fn process(&mut self, block: &[u8; 64]) {
        let mut w = [Wrapping(0u32); 80];
        for (t, word) in block.chunks_exact(4).enumerate() {
            w[t] = Wrapping(u32::from_be_bytes([word[0], word[1], word[2], word[3]]));
        }
        for t in 16..80 {
            w[t] = Wrapping(
                (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16])
                    .0
                    .rotate_left(1),
            );
        }
        let ihv_in = self.ihv;
        let (out, s58, s65) = compress(&ihv_in, &w);
        self.ihv = out;
        if self.collision {
            return;
        }
        let mask = tables::ubc_check(&w);
        if mask == 0 {
            return;
        }
        for dv in &tables::DVS {
            if mask & (1 << dv.bit) == 0 {
                continue;
            }
            let mut w2 = w;
            for (x, d) in w2.iter_mut().zip(dv.dm) {
                *x ^= d;
            }
            let state = if dv.step == 58 { &s58 } else { &s65 };
            let (in2, out2) = recompress(dv.step, &w2, state);
            #[cfg(test)]
            {
                self.recompressions += 1;
            }
            if out2 == out || self.reduced_collision(&in2, &ihv_in) {
                self.collision = true;
                return;
            }
        }
    }
}

impl Sha1Dc {
    /// The reference's reduced-step test: the reconstructed block starts
    /// from this block's chaining value. Never in a build outside the tests.
    #[cfg(test)]
    fn reduced_collision(&self, in2: &[u32; 5], ihv_in: &[u32; 5]) -> bool {
        self.reduced_round && in2 == ihv_in
    }

    #[cfg(not(test))]
    fn reduced_collision(&self, _: &[u32; 5], _: &[u32; 5]) -> bool {
        false
    }
}

fn f(t: usize, b: u32, c: u32, d: u32) -> u32 {
    match t {
        0..=19 => d ^ (b & (c ^ d)),
        20..=39 | 60..=79 => b ^ c ^ d,
        _ => (b & c) | (d & (b | c)),
    }
}

fn k(t: usize) -> u32 {
    match t {
        0..=19 => 0x5A82_7999,
        20..=39 => 0x6ED9_EBA1,
        40..=59 => 0x8F1B_BCDC,
        _ => 0xCA62_C1D6,
    }
}

/// The state (A, B, C, D, E) after step `t` of FIPS 180-4's loop, from
/// the state before it.
fn step(t: usize, s: [u32; 5], w: &[Wrapping<u32>; 80]) -> [u32; 5] {
    let [a, b, c, d, e] = s;
    let tmp = a
        .rotate_left(5)
        .wrapping_add(f(t, b, c, d))
        .wrapping_add(e)
        .wrapping_add(k(t))
        .wrapping_add(w[t].0);
    [tmp, a, b.rotate_left(30), c, d]
}

/// The state before step `t`, from the state after it: `step` undone.
fn unstep(t: usize, s: [u32; 5], w: &[Wrapping<u32>; 80]) -> [u32; 5] {
    let [tmp, a, b30, c, d] = s;
    let b = b30.rotate_right(30);
    let e = tmp
        .wrapping_sub(a.rotate_left(5))
        .wrapping_sub(f(t, b, c, d))
        .wrapping_sub(k(t))
        .wrapping_sub(w[t].0);
    [a, b, c, d, e]
}

/// The compression function on an expanded block, returning the output
/// chaining value and the states before steps 58 and 65.
fn compress(ihv: &[u32; 5], w: &[Wrapping<u32>; 80]) -> ([u32; 5], [u32; 5], [u32; 5]) {
    let mut s = *ihv;
    let (mut s58, mut s65) = ([0; 5], [0; 5]);
    for t in 0..80 {
        if t == 58 {
            s58 = s;
        } else if t == 65 {
            s65 = s;
        }
        s = step(t, s, w);
    }
    (add(ihv, &s), s58, s65)
}

/// From the state before step `from` and an expanded block, the chaining
/// value the block must have started from (steps undone back to 0) and the
/// one it ends with (steps run on to 80).
fn recompress(from: usize, w: &[Wrapping<u32>; 80], state: &[u32; 5]) -> ([u32; 5], [u32; 5]) {
    let mut s = *state;
    for t in (0..from).rev() {
        s = unstep(t, s, w);
    }
    let ihv_in = s;
    let mut s = *state;
    for t in from..80 {
        s = step(t, s, w);
    }
    (ihv_in, add(&ihv_in, &s))
}

fn add(a: &[u32; 5], b: &[u32; 5]) -> [u32; 5] {
    let mut out = [0; 5];
    for i in 0..5 {
        out[i] = a[i].wrapping_add(b[i]);
    }
    out
}

impl ic_core::traits::SelfTest for Sha1Dc {
    /// FIPS 180-2 appendix A.1, the message "abc". The unit tests exercise
    /// collision detection against published fixtures.
    fn self_test() -> Result<()> {
        let got = Self::digest(b"abc")?;
        let want = [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ];
        ic_core::ensure!(ic_core::ct::verify(&want, &got), SelfTestFailed, "sha-1");
        Ok(())
    }
}

#[cfg(test)]
mod tests;
