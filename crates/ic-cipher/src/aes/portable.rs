//! The portable, constant-time AES backend.
//!
//! Works on every target, computes its S-box algebraically rather than reading
//! a table, and is the reference against which the accelerated backends are
//! differentially tested.

use crate::gf;
use ic_core::{ensure, Result, Zeroize};

/// AES block size in bytes.
pub const BLOCK_LEN: usize = 16;

/// Round keys for the widest schedule (AES-256 has 15).
pub(crate) const MAX_ROUND_KEYS: usize = 15 * BLOCK_LEN;

/// Round-constant sequence for the key schedule, `rcon[i] = x^i` in GF(2^8).
fn rcon(i: usize) -> u8 {
    let mut c = 1u8;
    for _ in 1..i {
        c = gf::xtime(c);
    }
    c
}

/// An expanded AES key schedule.
///
/// This is the *only* key expansion in the library. The accelerated backends
/// consume its output rather than reimplementing it, so there is one
/// recurrence to get right and no second one to diverge from it.
///
/// One thing in it can come from a backend: the S-box that `SubWord` applies
/// (`Schedule::expand_with`). The AES-NI backend evaluates it with
/// `AESENCLAST`, the same function computed by the hardware. Expansion is off
/// the hot path only while a key is used for many messages; where a key is
/// set up per message, the byte-at-a-time algebraic S-box here, some 2
/// microseconds over an AES-256 schedule, was nearly all of setting up an
/// AES-GCM key.
///
/// Dropping the schedule zeroizes it, so round keys never outlive the value.
#[derive(Clone)]
pub struct Schedule {
    round_keys: [u8; MAX_ROUND_KEYS],
    pub(crate) rounds: usize,
}

impl Drop for Schedule {
    fn drop(&mut self) {
        self.round_keys.zeroize();
    }
}

impl Schedule {
    /// A schedule holding no key: every round key zero, no rounds. For
    /// storage that [`Schedule::expand_into`] then keys where it lies.
    pub(crate) const fn zeroed() -> Self {
        Self {
            round_keys: [0u8; MAX_ROUND_KEYS],
            rounds: 0,
        }
    }

    /// Expand a 16, 24, or 32 byte key.
    pub fn expand(key: &[u8]) -> Result<Self> {
        Self::expand_with(key, |w| u32::from_le_bytes(w.to_le_bytes().map(gf::sbox)))
    }

    /// [`Schedule::expand`] into this schedule, where it lies, replacing
    /// whatever key it held. A key of another length is refused, and the
    /// schedule left as it was.
    pub(crate) fn expand_into(&mut self, key: &[u8]) -> Result<()> {
        self.expand_into_with(key, |w| u32::from_le_bytes(w.to_le_bytes().map(gf::sbox)))
    }

    /// [`Schedule::expand_with`] into this schedule, where it lies: the
    /// words are written straight into the round keys rather than into a
    /// local array moved into a new schedule, which left the expanded key in
    /// a dead frame (docs/CONSTANT_TIME.md, "Keyed in place").
    #[inline]
    pub(crate) fn expand_into_with(
        &mut self,
        key: &[u8],
        sub_word: impl Fn(u32) -> u32,
    ) -> Result<()> {
        match key.len() {
            16 => self.expand_nk_into::<4>(key, sub_word),
            24 => self.expand_nk_into::<6>(key, sub_word),
            32 => self.expand_nk_into::<8>(key, sub_word),
            _ => {
                return Err(ic_core::err!(
                    InvalidLength,
                    "aes key must be 16, 24, or 32 bytes"
                ))
            }
        }
        Ok(())
    }

    /// FIPS 197 §5.2 for a key of `NK` words, into `self`; `key` is
    /// `4 * NK` bytes.
    #[inline(always)]
    fn expand_nk_into<const NK: usize>(&mut self, key: &[u8], sub_word: impl Fn(u32) -> u32) {
        let rounds = NK + 6;
        let total_words = (rounds + 1) * 4;
        let mut w = [0u32; MAX_ROUND_KEYS / 4];
        for (word, bytes) in w.iter_mut().zip(key.chunks_exact(4)) {
            *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        for i in NK..total_words {
            let mut t = w[i - 1];
            if i % NK == 0 {
                // RotWord moves the first byte, the least significant here,
                // to the end.
                t = sub_word(t.rotate_right(8)) ^ u32::from(rcon(i / NK));
            } else if NK > 6 && i % NK == 4 {
                t = sub_word(t);
            }
            w[i] = w[i - NK] ^ t;
        }
        for (bytes, word) in self.round_keys.chunks_exact_mut(4).zip(w.iter()) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        w.zeroize();
        self.rounds = rounds;
    }

    /// [`Schedule::expand`], with `sub_word` as `SubWord`: the AES S-box
    /// applied to each byte of a word, whose first byte is its least
    /// significant.
    ///
    /// `sub_word` sees key material, so it must be constant time, and it must
    /// be the S-box: `hardware_sub_word_expands_every_key_as_the_portable_one_does`
    /// holds the AES-NI one to the portable one over many keys of each length.
    ///
    /// On whole words, as FIPS 197 §5.2 writes it. It ran on bytes before,
    /// storing each word a byte at a time and reading it back as the next
    /// word's input; once the S-box was cheap, moving to words took the
    /// AES-NI expansion from about 240 to about 80 ns, most likely because a
    /// load cannot be forwarded from four narrower stores still in flight.
    #[inline]
    pub(crate) fn expand_with(key: &[u8], sub_word: impl Fn(u32) -> u32) -> Result<Self> {
        // One copy of the recurrence per key length, so that `NK` is a
        // constant in each and `i % NK` is not a division on every word.
        match key.len() {
            16 => Ok(Self::expand_nk::<4>(key, sub_word)),
            24 => Ok(Self::expand_nk::<6>(key, sub_word)),
            32 => Ok(Self::expand_nk::<8>(key, sub_word)),
            _ => Err(ic_core::err!(
                InvalidLength,
                "aes key must be 16, 24, or 32 bytes"
            )),
        }
    }

    /// FIPS 197 §5.2 for a key of `NK` words; `key` is `4 * NK` bytes.
    #[inline(always)]
    fn expand_nk<const NK: usize>(key: &[u8], sub_word: impl Fn(u32) -> u32) -> Self {
        let mut schedule = Self::zeroed();
        schedule.expand_nk_into::<NK>(key, sub_word);
        schedule
    }

    /// An AES-256 schedule from its fifteen round keys, as expanded, for
    /// `ct_probes`: the probe fixes the round count, so the compiled code
    /// read is the one AES-256 runs. Not API.
    #[cfg(all(
        any(
            all(target_arch = "aarch64", feature = "aarch64-crypto"),
            target_arch = "x86_64"
        ),
        feature = "ct-probes",
        not(ic_approved_only)
    ))]
    pub(crate) fn from_aes256_round_keys(round_keys: &[u8; 240]) -> Self {
        let mut rk = [0u8; MAX_ROUND_KEYS];
        rk[..240].copy_from_slice(round_keys);
        Self {
            round_keys: rk,
            rounds: 14,
        }
    }

    /// The round key for round `round`.
    #[inline]
    pub(crate) fn round_key(&self, round: usize) -> &[u8] {
        &self.round_keys[round * BLOCK_LEN..(round + 1) * BLOCK_LEN]
    }
}

#[inline]
fn add_round_key(state: &mut [u8; BLOCK_LEN], rk: &[u8]) {
    for i in 0..BLOCK_LEN {
        state[i] ^= rk[i];
    }
}

#[inline]
fn sub_bytes(state: &mut [u8; BLOCK_LEN]) {
    for b in state.iter_mut() {
        *b = gf::sbox(*b);
    }
}

#[inline]
fn inv_sub_bytes(state: &mut [u8; BLOCK_LEN]) {
    for b in state.iter_mut() {
        *b = gf::inv_sbox(*b);
    }
}

/// ShiftRows on the column-major AES state: row `r` rotates left by `r`.
#[inline]
fn shift_rows(s: &mut [u8; BLOCK_LEN]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[c * 4 + r] = t[((c + r) % 4) * 4 + r];
        }
    }
}

#[inline]
fn inv_shift_rows(s: &mut [u8; BLOCK_LEN]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[((c + r) % 4) * 4 + r] = t[c * 4 + r];
        }
    }
}

#[inline]
fn mix_columns(s: &mut [u8; BLOCK_LEN]) {
    for c in 0..4 {
        let col = [s[c * 4], s[c * 4 + 1], s[c * 4 + 2], s[c * 4 + 3]];
        s[c * 4] = gf::xtime(col[0]) ^ (gf::xtime(col[1]) ^ col[1]) ^ col[2] ^ col[3];
        s[c * 4 + 1] = col[0] ^ gf::xtime(col[1]) ^ (gf::xtime(col[2]) ^ col[2]) ^ col[3];
        s[c * 4 + 2] = col[0] ^ col[1] ^ gf::xtime(col[2]) ^ (gf::xtime(col[3]) ^ col[3]);
        s[c * 4 + 3] = (gf::xtime(col[0]) ^ col[0]) ^ col[1] ^ col[2] ^ gf::xtime(col[3]);
    }
}

#[inline]
fn inv_mix_columns(s: &mut [u8; BLOCK_LEN]) {
    for c in 0..4 {
        let col = [s[c * 4], s[c * 4 + 1], s[c * 4 + 2], s[c * 4 + 3]];
        s[c * 4] =
            gf::mul(col[0], 14) ^ gf::mul(col[1], 11) ^ gf::mul(col[2], 13) ^ gf::mul(col[3], 9);
        s[c * 4 + 1] =
            gf::mul(col[0], 9) ^ gf::mul(col[1], 14) ^ gf::mul(col[2], 11) ^ gf::mul(col[3], 13);
        s[c * 4 + 2] =
            gf::mul(col[0], 13) ^ gf::mul(col[1], 9) ^ gf::mul(col[2], 14) ^ gf::mul(col[3], 11);
        s[c * 4 + 3] =
            gf::mul(col[0], 11) ^ gf::mul(col[1], 13) ^ gf::mul(col[2], 9) ^ gf::mul(col[3], 14);
    }
}

/// Encrypt one block in place.
pub fn encrypt_block(sched: &Schedule, block: &mut [u8]) -> Result<()> {
    ensure!(block.len() == BLOCK_LEN, InvalidLength, "aes block");
    let mut s = [0u8; BLOCK_LEN];
    s.copy_from_slice(block);
    add_round_key(&mut s, sched.round_key(0));
    for r in 1..sched.rounds {
        sub_bytes(&mut s);
        shift_rows(&mut s);
        mix_columns(&mut s);
        add_round_key(&mut s, sched.round_key(r));
    }
    sub_bytes(&mut s);
    shift_rows(&mut s);
    add_round_key(&mut s, sched.round_key(sched.rounds));
    block.copy_from_slice(&s);
    s.zeroize();
    Ok(())
}

/// Decrypt one block in place.
pub fn decrypt_block(sched: &Schedule, block: &mut [u8]) -> Result<()> {
    ensure!(block.len() == BLOCK_LEN, InvalidLength, "aes block");
    let mut s = [0u8; BLOCK_LEN];
    s.copy_from_slice(block);
    add_round_key(&mut s, sched.round_key(sched.rounds));
    for r in (1..sched.rounds).rev() {
        inv_shift_rows(&mut s);
        inv_sub_bytes(&mut s);
        add_round_key(&mut s, sched.round_key(r));
        inv_mix_columns(&mut s);
    }
    inv_shift_rows(&mut s);
    inv_sub_bytes(&mut s);
    add_round_key(&mut s, sched.round_key(0));
    block.copy_from_slice(&s);
    s.zeroize();
    Ok(())
}
