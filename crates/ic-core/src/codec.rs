//! Hex, Base64, and Base64url codecs.
//!
//! These exist so the CLI, MCP server, PEM and ontology exports can move key
//! material and test vectors around without pulling in a dependency. Both
//! directions are constant time in the *values* they carry, which matters
//! because private keys pass through them: a PKCS#8 key in PEM is Base64, and
//! agents paste hex keys into the CLI.
//!
//! # How, and what went wrong before
//!
//! No character is classified by a branch and no value indexes a table.
//!
//! - **Encoding** computes each character arithmetically: the offset from the
//!   value to its character changes at the alphabet's range boundaries, and
//!   each change is a mask made from the sign of a subtraction. A table of 64
//!   or 16 characters indexed by secret bits is a cache-timing channel when it
//!   spans two lines, and the encoders used one.
//! - **Decoding** computes a value and a validity mask for every character the
//!   same way, and accumulates the validity behind [`core::hint::black_box`].
//!   The input is rejected once, at the end, if any character was invalid.
//!
//! The decoders were written branch-free before, but each character's
//! validity was tested at once with `ensure!`, an early return, and every
//! compiler this workspace targets -- x86-64, both Cortex-M cores, 32-bit
//! RISC-V -- turned the OR of the class masks feeding that test into a chain
//! of short-circuit branches: plus? slash? upper case? lower case? digit? Which
//! branch left the chain was the class of a secret character. That is the
//! channel Sieck et al. used against PEM key decoding ("Util::Lookup", USENIX
//! Security 2021), and it was found here by reading the compiled code.

use crate::{ensure, err, Result};
use core::hint::black_box;

/// All ones when `x` is negative, else zero: the sign of a small difference,
/// spread across a byte.
#[inline(always)]
fn neg_mask(x: i16) -> u8 {
    (x >> 8) as u8
}

/// The lowercase hex digit for `n < 16`: `'0' + n`, and 39 more from 10 up,
/// since `'a' - '0' - 10 = 39`.
#[inline(always)]
fn hex_char(n: u8) -> u8 {
    let n16 = n as i16;
    n + b'0' + (neg_mask(9 - n16) & 39)
}

/// The standard-alphabet character for `v < 64`. The offset starts at `'A'`
/// and changes by 6 at 26 (`a`), by -75 at 52 (`0`), by -15 at 62 (`+`) and
/// by 3 at 63 (`/`); each change is masked in by the sign of `boundary - v`.
#[inline(always)]
fn base64_char(v: u8) -> u8 {
    let v16 = v as i16;
    let mut d = b'A' as i16;
    d += (neg_mask(25 - v16) & 6) as i16;
    d -= (neg_mask(51 - v16) & 75) as i16;
    d -= (neg_mask(61 - v16) & 15) as i16;
    d += (neg_mask(62 - v16) & 3) as i16;
    (v16 + d) as u8
}

/// The URL-safe Base64url character for `v < 64` (RFC 4648 §5). The offset
/// starts at `'A'` and changes by 6 at 26 (`a`), by -75 at 52 (`0`), by -13
/// at 62 (`-`) and by 49 at 63 (`_`); each change is masked in by the sign of
/// `boundary - v`.
#[inline(always)]
fn base64url_char(v: u8) -> u8 {
    let v16 = v as i16;
    let mut d = b'A' as i16;
    d += (neg_mask(25 - v16) & 6) as i16;
    d -= (neg_mask(51 - v16) & 75) as i16;
    d -= (neg_mask(61 - v16) & 13) as i16;
    d += (neg_mask(62 - v16) & 49) as i16;
    (v16 + d) as u8
}

/// Encode `input` as lowercase hex into `out`.
///
/// `out` must be exactly `2 * input.len()` bytes.
pub fn hex_encode(input: &[u8], out: &mut [u8]) -> Result<()> {
    ensure!(
        out.len() == input.len() * 2,
        InvalidLength,
        "hex output buffer"
    );
    for (i, &b) in input.iter().enumerate() {
        out[i * 2] = hex_char(b >> 4);
        out[i * 2 + 1] = hex_char(b & 0x0f);
    }
    Ok(())
}

/// Decode a hex string into `out`, accepting either case.
///
/// `out` must be exactly `input.len() / 2` bytes.
pub fn hex_decode(input: &[u8], out: &mut [u8]) -> Result<()> {
    ensure!(
        input.len().is_multiple_of(2),
        MalformedEncoding,
        "hex length must be even"
    );
    ensure!(
        out.len() == input.len() / 2,
        InvalidLength,
        "hex output buffer"
    );
    // All ones while every character so far has been a hex digit.
    let mut valid = 0xFFu8;
    for i in 0..out.len() {
        let (hi, ok_hi) = hex_nibble(input[i * 2]);
        let (lo, ok_lo) = hex_nibble(input[i * 2 + 1]);
        valid = black_box(valid & ok_hi & ok_lo);
        out[i] = (hi << 4) | lo;
    }
    if valid != 0xFF {
        // Nothing decoded from invalid input is left behind.
        out.fill(0);
    }
    ensure!(valid == 0xFF, MalformedEncoding, "hex digit");
    Ok(())
}

/// A hex digit's value, and all ones if `c` is one; both without a branch.
/// Each class's candidate value is masked in or out, so no arm can overflow on
/// a character it does not match.
#[inline(always)]
fn hex_nibble(c: u8) -> (u8, u8) {
    let digit = c.wrapping_sub(b'0');
    let lower = c.wrapping_sub(b'a');
    let upper = c.wrapping_sub(b'A');
    let m_digit = neg_mask(digit as i16 - 10);
    let m_lower = neg_mask(lower as i16 - 6);
    let m_upper = neg_mask(upper as i16 - 6);
    let value =
        (digit & m_digit) | (lower.wrapping_add(10) & m_lower) | (upper.wrapping_add(10) & m_upper);
    (value, m_digit | m_lower | m_upper)
}

/// Length of the standard-alphabet, padded Base64 encoding of `n` bytes.
pub const fn base64_encoded_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// Encode `input` as padded standard Base64 into `out`.
pub fn base64_encode(input: &[u8], out: &mut [u8]) -> Result<()> {
    ensure!(
        out.len() == base64_encoded_len(input.len()),
        InvalidLength,
        "base64 output buffer"
    );
    let mut oi = 0;
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | c[2] as u32;
        out[oi] = base64_char((n >> 18) as u8 & 63);
        out[oi + 1] = base64_char((n >> 12) as u8 & 63);
        out[oi + 2] = base64_char((n >> 6) as u8 & 63);
        out[oi + 3] = base64_char(n as u8 & 63);
        oi += 4;
    }
    // The remainder's length is the input's length mod 3, which is public.
    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        1 => {
            let n = (rem[0] as u32) << 16;
            out[oi] = base64_char((n >> 18) as u8 & 63);
            out[oi + 1] = base64_char((n >> 12) as u8 & 63);
            out[oi + 2] = b'=';
            out[oi + 3] = b'=';
        }
        _ => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out[oi] = base64_char((n >> 18) as u8 & 63);
            out[oi + 1] = base64_char((n >> 12) as u8 & 63);
            out[oi + 2] = base64_char((n >> 6) as u8 & 63);
            out[oi + 3] = b'=';
        }
    }
    Ok(())
}

/// Decode padded standard Base64, returning the number of bytes written.
///
/// Strict RFC 4648: `=` is accepted only as padding, in the last one or two
/// positions, and every other character must be in the standard alphabet.
pub fn base64_decode(input: &[u8], out: &mut [u8]) -> Result<usize> {
    ensure!(
        input.len().is_multiple_of(4),
        MalformedEncoding,
        "base64 length"
    );
    if input.is_empty() {
        return Ok(0);
    }
    // How much padding there is follows from the length of what was encoded,
    // which the output length reveals anyway.
    let pad = usize::from(input[input.len() - 1] == b'=')
        + usize::from(input.len() >= 2 && input[input.len() - 2] == b'=');
    let decoded = input.len() / 4 * 3 - pad;
    ensure!(out.len() >= decoded, InvalidLength, "base64 output buffer");

    // All ones while every character so far has been valid in its place.
    let mut valid = 0xFFu8;
    let data_chars = input.len() - pad;
    let mut oi = 0;
    for (bi, block) in input.chunks_exact(4).enumerate() {
        let mut n: u32 = 0;
        for (j, &c) in block.iter().enumerate() {
            let (v, ok) = base64_value(c);
            // A padding position must hold `=` and contributes zero bits; any
            // other must hold an alphabet character. Which positions are
            // padding is public.
            let is_pad_pos = bi * 4 + j >= data_chars;
            let ok = if is_pad_pos {
                neg_mask(-i16::from(c == b'='))
            } else {
                ok
            };
            valid = black_box(valid & ok);
            n |= (v as u32) << (18 - 6 * j);
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        for &b in &bytes {
            if oi < decoded {
                out[oi] = b;
                oi += 1;
            }
        }
    }
    if valid != 0xFF {
        out[..decoded].fill(0);
    }
    ensure!(valid == 0xFF, MalformedEncoding, "base64 character");
    Ok(decoded)
}

/// A standard-alphabet character's value, and all ones if `c` is one; both
/// without a branch. An invalid character's value is zero.
#[inline(always)]
fn base64_value(c: u8) -> (u8, u8) {
    let upper = c.wrapping_sub(b'A');
    let lower = c.wrapping_sub(b'a');
    let digit = c.wrapping_sub(b'0');
    let m_upper = neg_mask(upper as i16 - 26);
    let m_lower = neg_mask(lower as i16 - 26);
    let m_digit = neg_mask(digit as i16 - 10);
    // Zero exactly when c is the character: then the difference minus one is
    // negative. `c ^ x` is below 256, so no other value reaches it.
    let m_plus = neg_mask((c ^ b'+') as i16 - 1);
    let m_slash = neg_mask((c ^ b'/') as i16 - 1);
    let value = (upper & m_upper)
        | (lower.wrapping_add(26) & m_lower)
        | (digit.wrapping_add(52) & m_digit)
        | (62 & m_plus)
        | (63 & m_slash);
    (value, m_upper | m_lower | m_digit | m_plus | m_slash)
}

/// A URL-safe Base64url character's value (RFC 4648 §5), and all ones if `c`
/// is one; both without a branch. An invalid character's value is zero.
#[inline(always)]
fn base64url_value(c: u8) -> (u8, u8) {
    let upper = c.wrapping_sub(b'A');
    let lower = c.wrapping_sub(b'a');
    let digit = c.wrapping_sub(b'0');
    let m_upper = neg_mask(upper as i16 - 26);
    let m_lower = neg_mask(lower as i16 - 26);
    let m_digit = neg_mask(digit as i16 - 10);
    // Zero exactly when c is the character: then the difference minus one is
    // negative. `c ^ x` is below 256, so no other value reaches it.
    let m_dash = neg_mask((c ^ b'-') as i16 - 1);
    let m_under = neg_mask((c ^ b'_') as i16 - 1);
    let value = (upper & m_upper)
        | (lower.wrapping_add(26) & m_lower)
        | (digit.wrapping_add(52) & m_digit)
        | (62 & m_dash)
        | (63 & m_under);
    (value, m_upper | m_lower | m_digit | m_dash | m_under)
}

/// Length of the URL-safe, padded Base64url encoding of `input_len` bytes
/// (RFC 4648 §5).
///
/// Saturates at `usize::MAX` if the encoded length would overflow `usize`.
pub const fn base64url_encoded_len(input_len: usize) -> usize {
    input_len.div_ceil(3).saturating_mul(4)
}

/// Length of the URL-safe, unpadded Base64url encoding of `input_len` bytes
/// (RFC 4648 §5).
///
/// Saturates at `usize::MAX` if the encoded length would overflow `usize`.
pub const fn base64url_encoded_len_nopad(input_len: usize) -> usize {
    let tail = match input_len % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    (input_len / 3).saturating_mul(4).saturating_add(tail)
}

/// Encode `input` as padded URL-safe Base64url (RFC 4648 §5) into `out`,
/// returning the number of bytes written.
pub fn base64url_encode(input: &[u8], out: &mut [u8]) -> Result<usize> {
    let needed = base64url_encoded_len(input.len());
    ensure!(
        out.len() >= needed,
        InvalidLength,
        "base64url output buffer"
    );
    let mut oi = 0;
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | c[2] as u32;
        out[oi] = base64url_char((n >> 18) as u8 & 63);
        out[oi + 1] = base64url_char((n >> 12) as u8 & 63);
        out[oi + 2] = base64url_char((n >> 6) as u8 & 63);
        out[oi + 3] = base64url_char(n as u8 & 63);
        oi += 4;
    }
    // The remainder's length is the input's length mod 3, which is public.
    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        1 => {
            let n = (rem[0] as u32) << 16;
            out[oi] = base64url_char((n >> 18) as u8 & 63);
            out[oi + 1] = base64url_char((n >> 12) as u8 & 63);
            out[oi + 2] = b'=';
            out[oi + 3] = b'=';
        }
        _ => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out[oi] = base64url_char((n >> 18) as u8 & 63);
            out[oi + 1] = base64url_char((n >> 12) as u8 & 63);
            out[oi + 2] = base64url_char((n >> 6) as u8 & 63);
            out[oi + 3] = b'=';
        }
    }
    Ok(needed)
}

/// Encode `input` as unpadded URL-safe Base64url (RFC 4648 §5) into `out`,
/// returning the number of bytes written.
pub fn base64url_encode_nopad(input: &[u8], out: &mut [u8]) -> Result<usize> {
    let needed = base64url_encoded_len_nopad(input.len());
    ensure!(
        out.len() >= needed,
        InvalidLength,
        "base64url output buffer"
    );
    let mut oi = 0;
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | c[2] as u32;
        out[oi] = base64url_char((n >> 18) as u8 & 63);
        out[oi + 1] = base64url_char((n >> 12) as u8 & 63);
        out[oi + 2] = base64url_char((n >> 6) as u8 & 63);
        out[oi + 3] = base64url_char(n as u8 & 63);
        oi += 4;
    }
    // The remainder's length is the input's length mod 3, which is public.
    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        1 => {
            let n = (rem[0] as u32) << 16;
            out[oi] = base64url_char((n >> 18) as u8 & 63);
            out[oi + 1] = base64url_char((n >> 12) as u8 & 63);
        }
        _ => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out[oi] = base64url_char((n >> 18) as u8 & 63);
            out[oi + 1] = base64url_char((n >> 12) as u8 & 63);
            out[oi + 2] = base64url_char((n >> 6) as u8 & 63);
        }
    }
    Ok(needed)
}

/// Decode padded URL-safe Base64url (RFC 4648 §5), returning the number of
/// bytes written.
///
/// Strict RFC 4648 §3.5 and §5: input length must be a multiple of 4, `=` is
/// accepted only as trailing padding (at most two positions), every other
/// character must be in the Base64url alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`),
/// and non-zero trailing pad bits are rejected in constant time. On any error,
/// `out` is wiped to zero.
pub fn base64url_decode(input: &[u8], out: &mut [u8]) -> Result<usize> {
    if !input.len().is_multiple_of(4) {
        out.fill(0);
        return Err(err!(MalformedEncoding, "base64url length"));
    }
    if input.is_empty() {
        return Ok(0);
    }

    let n_blocks = input.len() / 4;
    let full_out_len = n_blocks * 3;
    let last = &input[input.len() - 4..];
    let c0 = last[0];
    let c1 = last[1];
    let c2 = last[2];
    let c3 = last[3];

    // Canonical padding masks: `=` may appear only at the end, as `=` (pad = 1)
    // or `==` (pad = 2). A lone `=` at `c2` with `c3 != '='` leaves `m_eq2 = 0`
    // and fails alphabet validation below.
    let m_eq3 = neg_mask((c3 ^ b'=') as i16 - 1);
    let m_eq2 = neg_mask((c2 ^ b'=') as i16 - 1) & m_eq3;
    let pad = usize::from(m_eq3 & 1) + usize::from(m_eq2 & 1);
    let decoded = full_out_len - pad;

    let has_full_out = out.len() >= full_out_len;
    if !has_full_out && out.len() < decoded {
        out.fill(0);
        return Err(err!(InvalidLength, "base64url output buffer"));
    }

    // All ones while every character and trailing-bit check so far has passed.
    let mut valid = 0xFFu8;

    // Every block before the final 4-character block must contain only alphabet
    // characters (never `=`).
    let mut oi = 0;
    for block in input[..input.len() - 4].chunks_exact(4) {
        let (v0, ok0) = base64url_value(block[0]);
        let (v1, ok1) = base64url_value(block[1]);
        let (v2, ok2) = base64url_value(block[2]);
        let (v3, ok3) = base64url_value(block[3]);
        valid = black_box(valid & ok0 & ok1 & ok2 & ok3);
        out[oi] = (v0 << 2) | (v1 >> 4);
        out[oi + 1] = (v1 << 4) | (v2 >> 2);
        out[oi + 2] = (v2 << 6) | v3;
        oi += 3;
    }

    // Final 4-character block with constant-time canonical trailing-bit check
    // (RFC 4648 §3.5): bottom 4 bits of `v1` must be 0 for `XX==`, and bottom
    // 2 bits of `v2` must be 0 for `XXX=`.
    let (v0, ok0) = base64url_value(c0);
    let (v1, ok1) = base64url_value(c1);
    let (v2, ok2) = base64url_value(c2);
    let (v3, ok3) = base64url_value(c3);
    let ok2 = ok2 | m_eq2;
    let ok3 = ok3 | m_eq3;
    let m_pad1 = m_eq3 & !m_eq2;
    let bad_bits = ((v1 & 0x0F) & m_eq2) | ((v2 & 0x03) & m_pad1);
    let ok_canon = neg_mask(bad_bits as i16 - 1);
    valid = black_box(valid & ok0 & ok1 & ok2 & ok3 & ok_canon);

    let b0 = (v0 << 2) | (v1 >> 4);
    let b1 = (v1 << 4) | (v2 >> 2);
    let b2 = (v2 << 6) | v3;

    if has_full_out {
        let m_write1 = !m_eq2;
        let m_write2 = !m_eq3;
        out[oi] = b0;
        out[oi + 1] = (b1 & m_write1) | (out[oi + 1] & !m_write1);
        out[oi + 2] = (b2 & m_write2) | (out[oi + 2] & !m_write2);
        for b in &mut out[..full_out_len] {
            *b &= valid;
        }
        if valid != 0xFF {
            out[full_out_len..].fill(0);
            return Err(err!(MalformedEncoding, "base64url character"));
        }
    } else {
        out[oi] = b0;
        if decoded > oi + 1 {
            out[oi + 1] = b1;
        }
        for b in out.iter_mut() {
            *b &= valid;
        }
        ensure!(valid == 0xFF, MalformedEncoding, "base64url character");
    }

    Ok(decoded)
}

/// Decode unpadded URL-safe Base64url (RFC 4648 §5), returning the number of
/// bytes written.
///
/// Rejects `=`, rejects `input.len() % 4 == 1`, rejects any character outside
/// the Base64url alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`), and enforces
/// canonical zero trailing bits (RFC 4648 §3.5) in constant time. On any error,
/// `out` is wiped to zero.
pub fn base64url_decode_nopad(input: &[u8], out: &mut [u8]) -> Result<usize> {
    let rem = input.len() % 4;
    if rem == 1 {
        out.fill(0);
        return Err(err!(MalformedEncoding, "base64url length"));
    }
    if input.is_empty() {
        return Ok(0);
    }

    let full_blocks = input.len() / 4;
    let tail_bytes = match rem {
        0 => 0,
        2 => 1,
        _ => 2,
    };
    let decoded = full_blocks * 3 + tail_bytes;
    if out.len() < decoded {
        out.fill(0);
        return Err(err!(InvalidLength, "base64url output buffer"));
    }

    let mut valid = 0xFFu8;
    let mut chunks = input.chunks_exact(4);
    let mut oi = 0;
    for block in &mut chunks {
        let (v0, ok0) = base64url_value(block[0]);
        let (v1, ok1) = base64url_value(block[1]);
        let (v2, ok2) = base64url_value(block[2]);
        let (v3, ok3) = base64url_value(block[3]);
        valid = black_box(valid & ok0 & ok1 & ok2 & ok3);
        out[oi] = (v0 << 2) | (v1 >> 4);
        out[oi + 1] = (v1 << 4) | (v2 >> 2);
        out[oi + 2] = (v2 << 6) | v3;
        oi += 3;
    }

    // The remainder's length is the input's length mod 4, which is public.
    let tail = chunks.remainder();
    match tail.len() {
        0 => {}
        2 => {
            let (v0, ok0) = base64url_value(tail[0]);
            let (v1, ok1) = base64url_value(tail[1]);
            let ok_canon = neg_mask((v1 & 0x0F) as i16 - 1);
            valid = black_box(valid & ok0 & ok1 & ok_canon);
            out[oi] = (v0 << 2) | (v1 >> 4);
        }
        _ => {
            // `tail.len() == 3` (`rem == 1` was rejected above).
            let (v0, ok0) = base64url_value(tail[0]);
            let (v1, ok1) = base64url_value(tail[1]);
            let (v2, ok2) = base64url_value(tail[2]);
            let ok_canon = neg_mask((v2 & 0x03) as i16 - 1);
            valid = black_box(valid & ok0 & ok1 & ok2 & ok_canon);
            out[oi] = (v0 << 2) | (v1 >> 4);
            out[oi + 1] = (v1 << 4) | (v2 >> 2);
        }
    }

    for b in &mut out[..decoded] {
        *b &= valid;
    }
    if valid != 0xFF {
        out[decoded..].fill(0);
        return Err(err!(MalformedEncoding, "base64url character"));
    }
    Ok(decoded)
}

// With `alloc` as well as `std`, so that crates without `std` can decode the
// hex in their tests.
#[cfg(any(test, feature = "std", feature = "alloc"))]
mod alloc_helpers {
    use super::*;
    use alloc::{string::String, vec, vec::Vec};

    /// Encode `input` as a lowercase hex `String`.
    pub fn hex(input: &[u8]) -> String {
        let mut buf = vec![0u8; input.len() * 2];
        hex_encode(input, &mut buf).expect("buffer sized exactly");
        String::from_utf8(buf).expect("hex alphabet is ASCII")
    }

    /// Decode a hex string into a freshly allocated `Vec`.
    pub fn unhex(input: &str) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; input.len() / 2];
        hex_decode(input.as_bytes(), &mut buf)?;
        Ok(buf)
    }

    /// Encode `input` as a padded standard Base64 `String`.
    pub fn b64(input: &[u8]) -> String {
        let mut buf = vec![0u8; base64_encoded_len(input.len())];
        base64_encode(input, &mut buf).expect("buffer sized exactly");
        String::from_utf8(buf).expect("base64 alphabet is ASCII")
    }

    /// Decode a padded standard Base64 string into a freshly allocated `Vec`.
    pub fn unb64(input: &str) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; input.len() / 4 * 3];
        let n = base64_decode(input.as_bytes(), &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Encode `input` as a padded URL-safe Base64url `String` (RFC 4648 §5).
    pub fn b64url(input: &[u8]) -> String {
        let mut buf = vec![0u8; base64url_encoded_len(input.len())];
        let n = base64url_encode(input, &mut buf).expect("buffer sized exactly");
        debug_assert_eq!(n, buf.len());
        String::from_utf8(buf).expect("base64url alphabet is ASCII")
    }

    /// Encode `input` as an unpadded URL-safe Base64url `String` (RFC 4648 §5).
    pub fn b64url_nopad(input: &[u8]) -> String {
        let mut buf = vec![0u8; base64url_encoded_len_nopad(input.len())];
        let n = base64url_encode_nopad(input, &mut buf).expect("buffer sized exactly");
        debug_assert_eq!(n, buf.len());
        String::from_utf8(buf).expect("base64url alphabet is ASCII")
    }

    /// Decode a padded URL-safe Base64url string into a freshly allocated `Vec`.
    pub fn unb64url(input: &str) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; input.len() / 4 * 3];
        let n = base64url_decode(input.as_bytes(), &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Decode an unpadded URL-safe Base64url string into a freshly allocated `Vec`.
    pub fn unb64url_nopad(input: &str) -> Result<Vec<u8>> {
        let max_len = input.len() / 4 * 3 + (input.len() % 4).saturating_sub(1);
        let mut buf = vec![0u8; max_len];
        let n = base64url_decode_nopad(input.as_bytes(), &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

#[cfg(any(test, feature = "std", feature = "alloc"))]
pub use alloc_helpers::{b64, b64url, b64url_nopad, hex, unb64, unb64url, unb64url_nopad, unhex};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn hex_roundtrip() {
        let data = [0x00u8, 0x0f, 0xf0, 0xff, 0x42];
        let mut enc = [0u8; 10];
        hex_encode(&data, &mut enc).unwrap();
        assert_eq!(&enc, b"000ff0ff42");
        let mut dec = [0u8; 5];
        hex_decode(&enc, &mut dec).unwrap();
        assert_eq!(dec, data);
    }

    #[test]
    fn hex_accepts_uppercase_and_rejects_junk() {
        let mut dec = [0u8; 2];
        hex_decode(b"AbCd", &mut dec).unwrap();
        assert_eq!(dec, [0xab, 0xcd]);
        assert!(hex_decode(b"zz", &mut dec[..1]).is_err());
        assert!(hex_decode(b"abc", &mut dec).is_err());
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (plain, encoded) in [
            (&b""[..], ""),
            (&b"f"[..], "Zg=="),
            (&b"fo"[..], "Zm8="),
            (&b"foo"[..], "Zm9v"),
            (&b"foob"[..], "Zm9vYg=="),
            (&b"fooba"[..], "Zm9vYmE="),
            (&b"foobar"[..], "Zm9vYmFy"),
        ] {
            let mut enc = vec![0u8; base64_encoded_len(plain.len())];
            base64_encode(plain, &mut enc).unwrap();
            assert_eq!(
                core::str::from_utf8(&enc).unwrap(),
                encoded,
                "encoding {plain:?}"
            );

            let mut dec = vec![0u8; plain.len() + 3];
            let n = base64_decode(encoded.as_bytes(), &mut dec).unwrap();
            assert_eq!(&dec[..n], plain, "decoding {encoded}");
        }
    }

    /// Every byte through every decoder, against a lookup written the obvious
    /// way, and every value through every encoder against the alphabets.
    #[test]
    fn classification_agrees_with_the_alphabets_on_every_byte() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const B64URL: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for v in 0..16u8 {
            assert_eq!(hex_char(v), HEX[v as usize], "hex {v}");
        }
        for v in 0..64u8 {
            assert_eq!(base64_char(v), B64[v as usize], "base64 {v}");
            assert_eq!(base64url_char(v), B64URL[v as usize], "base64url {v}");
        }
        for c in 0..=255u8 {
            let want_hex = HEX
                .iter()
                .position(|&h| h == c.to_ascii_lowercase())
                .map(|i| i as u8);
            let (v, ok) = hex_nibble(c);
            match want_hex {
                Some(w) => assert_eq!((v, ok), (w, 0xFF), "hex {c:#04x}"),
                None => assert_eq!(ok, 0, "hex {c:#04x} accepted"),
            }
            let want_b64 = B64.iter().position(|&b| b == c).map(|i| i as u8);
            let (v, ok) = base64_value(c);
            match want_b64 {
                Some(w) => assert_eq!((v, ok), (w, 0xFF), "base64 {c:#04x}"),
                None => assert_eq!((v, ok), (0, 0), "base64 {c:#04x} accepted"),
            }
            let want_b64url = B64URL.iter().position(|&b| b == c).map(|i| i as u8);
            let (v, ok) = base64url_value(c);
            match want_b64url {
                Some(w) => assert_eq!((v, ok), (w, 0xFF), "base64url {c:#04x}"),
                None => assert_eq!((v, ok), (0, 0), "base64url {c:#04x} accepted"),
            }
        }
    }

    #[test]
    fn padding_is_accepted_only_where_it_belongs() {
        let mut out = [0u8; 6];
        assert!(base64_decode(b"Zm9vYg==", &mut out).is_ok());
        assert!(base64_decode(b"Zm9vYmE=", &mut out).is_ok());
        for bad in [
            &b"Zm=vYmFy"[..],
            b"=m9vYmFy",
            b"Zm9v=mFy",
            b"Zm9vY=E=",
            b"Zm9vYmF!",
        ] {
            let mut out = [0xAAu8; 6];
            assert!(base64_decode(bad, &mut out).is_err(), "{bad:?} accepted");
            assert!(
                out.iter().all(|&b| b == 0 || b == 0xAA),
                "{bad:?} left decoded bytes behind"
            );
        }
    }

    #[test]
    fn a_bad_digit_anywhere_is_rejected_and_nothing_is_left() {
        let mut out = [0u8; 4];
        for i in 0..8 {
            let mut text = *b"00112233";
            text[i] = b'g';
            assert!(hex_decode(&text, &mut out).is_err(), "position {i}");
            assert_eq!(out, [0; 4], "position {i} left bytes behind");
        }
    }

    #[test]
    fn string_helpers_roundtrip() {
        assert_eq!(hex(b"\xde\xad\xbe\xef"), "deadbeef");
        assert_eq!(unhex("deadbeef").unwrap(), b"\xde\xad\xbe\xef");
        assert_eq!(b64(b"foobar"), "Zm9vYmFy");
        assert_eq!(unb64("Zm9vYmE=").unwrap(), b"fooba");
        assert_eq!(b64url(b"\xfb\xff\xfe"), "-__-");
        assert_eq!(b64url(b"\xfb\xef"), "--8=");
        assert_eq!(b64url_nopad(b"\xfb\xef"), "--8");
        assert_eq!(unb64url("-__-").unwrap(), b"\xfb\xff\xfe");
        assert_eq!(unb64url("--8=").unwrap(), b"\xfb\xef");
        assert_eq!(unb64url_nopad("--8").unwrap(), b"\xfb\xef");
        assert!(unb64url("+//+").is_err());
        assert!(unb64url_nopad("--8=").is_err());
    }

    /// RFC 4648 §10 test vectors adapted to the §5 URL-safe alphabet, plus
    /// explicit byte patterns exercising sextets 62 (`-`) and 63 (`_`).
    #[test]
    fn base64url_matches_rfc4648_vectors_and_url_alphabet() {
        let vectors: &[(&[u8], &str, &str)] = &[
            (b"", "", ""),
            (b"f", "Zg==", "Zg"),
            (b"fo", "Zm8=", "Zm8"),
            (b"foo", "Zm9v", "Zm9v"),
            (b"foob", "Zm9vYg==", "Zm9vYg"),
            (b"fooba", "Zm9vYmE=", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy", "Zm9vYmFy"),
            // Sextets 62 ('-') and 63 ('_'):
            // 0xfb = 111110_11, 0xff = 1111_1111, 0xfe = 11_111110 -> 62, 63, 63, 62 -> "-__-"
            (b"\xfb\xff\xfe", "-__-", "-__-"),
            // 0xff = 111111_11, 0xef = 1110_1111, 0xff = 11_111111 -> 63, 62, 63, 63 -> "_-__"
            (b"\xff\xef\xff", "_-__", "_-__"),
            // 1-byte and 2-byte remainders producing '-' and '_'
            // 0xf8 = 111110_00 -> 62, 0 -> "-A=="
            (b"\xf8", "-A==", "-A"),
            // 0xfc = 111111_00 -> 63, 0 -> "_A=="
            (b"\xfc", "_A==", "_A"),
            // 0xfb, 0xff = 111110_11 1111_1111 -> 62, 63, 60 -> "-_8="
            (b"\xfb\xff", "-_8=", "-_8"),
            // 0xfb, 0xef = 111110_11 1110_1111 -> 62, 62, 60 -> "--8="
            (b"\xfb\xef", "--8=", "--8"),
            // 0xff, 0xff = 111111_11 1111_1111 -> 63, 63, 60 -> "__8="
            (b"\xff\xff", "__8=", "__8"),
        ];

        for &(plain, padded, nopad) in vectors {
            assert_eq!(base64url_encoded_len(plain.len()), padded.len());
            assert_eq!(base64url_encoded_len_nopad(plain.len()), nopad.len());

            // Padded encode & decode (exact buffer and oversized buffer).
            let mut enc = vec![0xCCu8; padded.len() + 3];
            let n = base64url_encode(plain, &mut enc).unwrap();
            assert_eq!(n, padded.len());
            assert_eq!(&enc[..n], padded.as_bytes());
            assert_eq!(&enc[n..], &[0xCC; 3]);

            let mut dec = vec![0xDDu8; plain.len() + 4];
            let dn = base64url_decode(padded.as_bytes(), &mut dec).unwrap();
            assert_eq!(dn, plain.len());
            assert_eq!(&dec[..dn], plain);
            assert_eq!(&dec[dn..], &[0xDD; 4]);

            // Exact-sized output buffer for padded decode (tests `out.len() < full_out_len`).
            let mut exact = vec![0xEEu8; plain.len()];
            let dn_exact = base64url_decode(padded.as_bytes(), &mut exact).unwrap();
            assert_eq!(dn_exact, plain.len());
            assert_eq!(&exact[..], plain);

            // Unpadded encode & decode.
            let mut enc_np = vec![0xCCu8; nopad.len() + 3];
            let n_np = base64url_encode_nopad(plain, &mut enc_np).unwrap();
            assert_eq!(n_np, nopad.len());
            assert_eq!(&enc_np[..n_np], nopad.as_bytes());
            assert_eq!(&enc_np[n_np..], &[0xCC; 3]);

            let mut dec_np = vec![0xDDu8; plain.len() + 4];
            let dn_np = base64url_decode_nopad(nopad.as_bytes(), &mut dec_np).unwrap();
            assert_eq!(dn_np, plain.len());
            assert_eq!(&dec_np[..dn_np], plain);
            assert_eq!(&dec_np[dn_np..], &[0xDD; 4]);
        }
    }

    #[test]
    fn base64url_roundtrips_every_length_up_to_64() {
        for len in 0..=64usize {
            // Deterministic pattern covering high bits so `-` and `_` occur frequently.
            let plain: alloc::vec::Vec<u8> = (0..len)
                .map(|i| ((i as u8).wrapping_mul(37)).wrapping_add(0xD0))
                .collect();

            let mut enc = vec![0u8; base64url_encoded_len(len)];
            let n = base64url_encode(&plain, &mut enc).unwrap();
            assert_eq!(n, enc.len());
            assert!(!enc.contains(&b'+') && !enc.contains(&b'/'));

            let mut dec = vec![0u8; len];
            let dn = base64url_decode(&enc, &mut dec).unwrap();
            assert_eq!(dn, len);
            assert_eq!(dec, plain);

            let mut enc_np = vec![0u8; base64url_encoded_len_nopad(len)];
            let n_np = base64url_encode_nopad(&plain, &mut enc_np).unwrap();
            assert_eq!(n_np, enc_np.len());
            assert!(!enc_np.contains(&b'=') && !enc_np.contains(&b'+') && !enc_np.contains(&b'/'));

            let mut dec_np = vec![0u8; len];
            let dn_np = base64url_decode_nopad(&enc_np, &mut dec_np).unwrap();
            assert_eq!(dn_np, len);
            assert_eq!(dec_np, plain);

            // Alloc helpers agree.
            assert_eq!(b64url(&plain).as_bytes(), &enc[..]);
            assert_eq!(b64url_nopad(&plain).as_bytes(), &enc_np[..]);
            assert_eq!(unb64url(&b64url(&plain)).unwrap(), plain);
            assert_eq!(unb64url_nopad(&b64url_nopad(&plain)).unwrap(), plain);
        }
    }

    #[test]
    fn base64url_rejects_invalid_characters_padding_and_lengths_and_wipes_out() {
        use crate::ErrorKind;

        let bad_padded: &[&[u8]] = &[
            // Standard Base64 characters forbidden in Base64url.
            b"+AAA",
            b"A+AA",
            b"AA+A",
            b"AAA+",
            b"/AAA",
            b"AAA/",
            b"Zm9v+//+",
            // Whitespace and non-ASCII.
            b" Zm9v",
            b"Zm9v ",
            b"Zm\n9v",
            b"Zm\r9v",
            b"Zm\t9v",
            b"Zm9\x80",
            b"Zm9\xff",
            // Missing / invalid lengths (not multiple of 4).
            b"A",
            b"Zg",
            b"Zm8",
            b"Zg=",
            b"Zm9vA",
            b"Zm9vYg",
            b"Zm9vYmE",
            // Misplaced or excessive `=`.
            b"====",
            b"A===",
            b"=AAA",
            b"A=AA",
            b"AA=A",
            b"A=B=",
            b"Zm=vYmFy",
            b"Zm9v=mFy",
            b"Zm9vY=E=",
            b"Zg==Zm9v",
        ];

        for &bad in bad_padded {
            // Oversized buffer.
            let mut out = [0xAAu8; 12];
            let err = base64url_decode(bad, &mut out)
                .expect_err("invalid padded base64url must be rejected");
            assert_eq!(err.kind(), ErrorKind::MalformedEncoding, "{bad:?}");
            assert_eq!(out, [0u8; 12], "{bad:?} must wipe output buffer on error");
        }

        // Exact-sized buffer wipe on error in the `out.len() < full_out_len` branch:
        // `Zh==` has pad=2 -> decoded=1, out.len()=1 < full_out_len=3.
        let mut exact_out = [0xAAu8; 1];
        assert_eq!(
            base64url_decode(b"Zh==", &mut exact_out)
                .unwrap_err()
                .kind(),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(exact_out, [0u8; 1]);

        let bad_nopad: &[&[u8]] = &[
            // Any `=` is rejected in unpadded mode.
            b"=",
            b"Zg==",
            b"Zm8=",
            b"Zm9vYg==",
            b"Zm9vYmE=",
            b"A=AA",
            // Length % 4 == 1 is impossible.
            b"A",
            b"Zm9vA",
            b"Zm9vYmFyZ",
            // Standard Base64 `+`, `/`.
            b"+A",
            b"/A",
            b"AA+",
            b"AA/",
            b"Zm9+",
            b"Zm9/",
            // Whitespace and non-ASCII.
            b" Zg",
            b"Zg ",
            b"Z\tg",
            b"Z\ng",
            b"Z\rg",
            b"Z\x80",
            b"Zm\xff",
        ];

        for &bad in bad_nopad {
            let mut out = [0xAAu8; 12];
            let err = base64url_decode_nopad(bad, &mut out)
                .expect_err("invalid unpadded base64url must be rejected");
            assert_eq!(err.kind(), ErrorKind::MalformedEncoding, "{bad:?}");
            assert_eq!(out, [0u8; 12], "{bad:?} must wipe output buffer on error");
        }
    }

    /// RFC 4648 §3.5: test every single 6-bit value for the final encoded
    /// character of both 2-char (`XX==` / `XX`) and 3-char (`XXX=` / `XXX`)
    /// remainders, alone and after a prefix block.
    #[test]
    fn base64url_enforces_every_canonical_trailing_bit() {
        use crate::ErrorKind;
        const B64URL: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

        // 2-character remainder: bottom 4 bits of the 2nd sextet must be zero.
        for (v1, &ch1) in B64URL.iter().enumerate() {
            let padded_single = [b'Z', ch1, b'=', b'='];
            let nopad_single = [b'Z', ch1];
            let padded_multi = [b'Z', b'm', b'9', b'v', b'Z', ch1, b'=', b'='];
            let nopad_multi = [b'Z', b'm', b'9', b'v', b'Z', ch1];

            let canonical = (v1 & 0x0F) == 0;
            let expected_byte = (25u8 << 2) | ((v1 as u8) >> 4);

            for (input, multi, padded) in [
                (&padded_single[..], false, true),
                (&nopad_single[..], false, false),
                (&padded_multi[..], true, true),
                (&nopad_multi[..], true, false),
            ] {
                let mut out = [0x55u8; 8];
                let res = if padded {
                    base64url_decode(input, &mut out)
                } else {
                    base64url_decode_nopad(input, &mut out)
                };
                if canonical {
                    let n = res.expect("canonical 2-char tail must succeed");
                    if multi {
                        assert_eq!(n, 4);
                        assert_eq!(&out[..4], &[b'f', b'o', b'o', expected_byte]);
                    } else {
                        assert_eq!(n, 1);
                        assert_eq!(out[0], expected_byte);
                    }
                } else {
                    assert_eq!(
                        res.expect_err("non-canonical 2-char tail must fail").kind(),
                        ErrorKind::MalformedEncoding,
                        "v1={v1} ({ch1:?}) padded={padded} multi={multi}"
                    );
                    assert_eq!(out, [0u8; 8], "failed decode must wipe out");
                }
            }
        }

        // 3-character remainder: bottom 2 bits of the 3rd sextet must be zero.
        for (v2, &ch2) in B64URL.iter().enumerate() {
            let padded_single = [b'Z', b'm', ch2, b'='];
            let nopad_single = [b'Z', b'm', ch2];
            let padded_multi = [b'Z', b'm', b'9', b'v', b'Z', b'm', ch2, b'='];
            let nopad_multi = [b'Z', b'm', b'9', b'v', b'Z', b'm', ch2];

            let canonical = (v2 & 0x03) == 0;
            // 'Z' = 25 (011001), 'm' = 38 (100110)
            let expected_b0 = (25u8 << 2) | (38u8 >> 4); // b'f'
            let expected_b1 = (38u8 << 4) | ((v2 as u8) >> 2);

            for (input, multi, padded) in [
                (&padded_single[..], false, true),
                (&nopad_single[..], false, false),
                (&padded_multi[..], true, true),
                (&nopad_multi[..], true, false),
            ] {
                let mut out = [0x55u8; 8];
                let res = if padded {
                    base64url_decode(input, &mut out)
                } else {
                    base64url_decode_nopad(input, &mut out)
                };
                if canonical {
                    let n = res.expect("canonical 3-char tail must succeed");
                    if multi {
                        assert_eq!(n, 5);
                        assert_eq!(&out[..5], &[b'f', b'o', b'o', expected_b0, expected_b1]);
                    } else {
                        assert_eq!(n, 2);
                        assert_eq!(&out[..2], &[expected_b0, expected_b1]);
                    }
                } else {
                    assert_eq!(
                        res.expect_err("non-canonical 3-char tail must fail").kind(),
                        ErrorKind::MalformedEncoding,
                        "v2={v2} ({ch2:?}) padded={padded} multi={multi}"
                    );
                    assert_eq!(out, [0u8; 8], "failed decode must wipe out");
                }
            }
        }
    }

    #[test]
    fn base64url_rejects_short_output_buffers_and_saturates_huge_lengths() {
        use crate::ErrorKind;

        let mut short = [0xAAu8; 3];
        assert_eq!(
            base64url_encode(b"f", &mut short).unwrap_err().kind(),
            ErrorKind::InvalidLength
        );
        let mut short_np = [0xAAu8; 1];
        assert_eq!(
            base64url_encode_nopad(b"f", &mut short_np)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength
        );

        let mut short_dec = [0xAAu8; 2];
        assert_eq!(
            base64url_decode(b"Zm9v", &mut short_dec)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength
        );
        assert_eq!(short_dec, [0u8; 2], "short decode buffer must be wiped");

        let mut short_dec_pad = [0xAAu8; 1];
        assert_eq!(
            base64url_decode(b"Zm8=", &mut short_dec_pad)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength
        );
        assert_eq!(short_dec_pad, [0u8; 1]);

        let mut short_dec_np = [0xAAu8; 1];
        assert_eq!(
            base64url_decode_nopad(b"Zm8", &mut short_dec_np)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength
        );
        assert_eq!(short_dec_np, [0u8; 1]);

        // Huge lengths must not panic or wrap around.
        assert_eq!(base64url_encoded_len(usize::MAX), usize::MAX);
        assert_eq!(base64url_encoded_len_nopad(usize::MAX), usize::MAX);
        let max_exact_blocks = usize::MAX / 4;
        let max_exact_input = max_exact_blocks * 3;
        assert_eq!(base64url_encoded_len(max_exact_input), max_exact_blocks * 4);
        assert_eq!(
            base64url_encoded_len_nopad(max_exact_input),
            max_exact_blocks * 4
        );
        assert_eq!(
            base64url_encoded_len_nopad(max_exact_input + 1),
            max_exact_blocks * 4 + 2
        );
        assert_eq!(
            base64url_encoded_len_nopad(max_exact_input + 2),
            max_exact_blocks * 4 + 3
        );
        assert_eq!(base64url_encoded_len(max_exact_input + 1), usize::MAX);
        assert_eq!(base64url_encoded_len_nopad(max_exact_input + 3), usize::MAX);
    }
}
