//! Secret buffers and the length-checked binary encoding every format here
//! uses: big-endian integers, fixed arrays, and `u32`-length-prefixed byte
//! strings. A reader refuses anything short, long or left over with
//! `MalformedEncoding`; it never panics on its input.

use alloc::vec::Vec;
use core::ops::Deref;
use ic_core::{ensure, Result, Zeroize, Zeroizing};

/// A 32-byte secret, erased on drop.
pub(crate) type Key32 = Zeroizing<[u8; 32]>;

/// A fresh, zeroed 32-byte secret.
pub(crate) fn key32() -> Key32 {
    Zeroizing::new([0u8; 32])
}

/// Bytes that are secret: erased when dropped, never printed, and not
/// comparable with `==` (compare with `ic_core::ct::verify`).
#[derive(Clone, Default)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Take ownership of `bytes`; they are erased when this is dropped.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// A copy of `bytes`.
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn as_mut_slice_crate(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        if len < self.0.len() {
            self.0[len..].zeroize();
            self.0.truncate(len);
        }
    }
}

impl Deref for SecretBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl core::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretBytes({} bytes)", self.0.len())
    }
}

/// An append-only encoder. Its buffer is erased on drop, since state blobs
/// pass through it in the clear before they are sealed.
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Raw bytes, no length: for fixed-size fields.
    pub(crate) fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    /// A `u32` length, then the bytes.
    pub(crate) fn var(&mut self, v: &[u8]) -> &mut Self {
        // Every caller's input is far below 4 GiB; saturate rather than wrap
        // so a mistake shows as a parse failure, not an aliasing.
        self.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
        self.raw(v)
    }

    /// An optional 32-byte value: a presence byte, then the bytes.
    pub(crate) fn opt32(&mut self, v: Option<&[u8; 32]>) -> &mut Self {
        match v {
            Some(k) => self.u8(1).raw(k),
            None => self.u8(0),
        }
    }

    /// An optional variable-size value of a length both sides know: a
    /// presence byte, then the bytes.
    pub(crate) fn opt(&mut self, v: Option<&[u8]>) -> &mut Self {
        match v {
            Some(k) => self.u8(1).raw(k),
            None => self.u8(0),
        }
    }

    /// The encoding, for a public message.
    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.buf)
    }

    /// The encoding, still treated as secret.
    pub(crate) fn into_secret(mut self) -> SecretBytes {
        SecretBytes(core::mem::take(&mut self.buf))
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.buf.as_mut_slice().zeroize();
    }
}

/// A bounds-checked decoder over a byte slice.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n);
        ensure!(
            matches!(end, Some(e) if e <= self.data.len()),
            MalformedEncoding,
            "ic-ratchet: input is truncated"
        );
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// `n` bytes, copied.
    pub(crate) fn vec(&mut self, n: usize) -> Result<Vec<u8>> {
        Ok(self.take(n)?.to_vec())
    }

    /// `n` secret bytes, copied into a buffer erased on drop.
    pub(crate) fn secret(&mut self, n: usize) -> Result<SecretBytes> {
        Ok(SecretBytes::from_slice(self.take(n)?))
    }

    /// What [`Writer::opt`] wrote, for a value of `n` bytes.
    pub(crate) fn opt_vec(&mut self, n: usize) -> Result<Option<Vec<u8>>> {
        Ok(if self.bool()? {
            Some(self.vec(n)?)
        } else {
            None
        })
    }

    pub(crate) fn key(&mut self) -> Result<Key32> {
        let mut k = key32();
        k.copy_from_slice(self.take(32)?);
        Ok(k)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(crate) fn var(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ic_core::err!(
                MalformedEncoding,
                "ic-ratchet: flag is not 0 or 1"
            )),
        }
    }

    pub(crate) fn opt_key(&mut self) -> Result<Option<Key32>> {
        Ok(if self.bool()? {
            Some(self.key()?)
        } else {
            None
        })
    }

    /// A count of items each at least `min_item` bytes long, refused if the
    /// rest of the input could not hold that many: an attacker-chosen count
    /// cannot make a caller reserve memory the input does not back.
    pub(crate) fn count(&mut self, min_item: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        let room = self.remaining() / min_item.max(1);
        ensure!(
            n <= room,
            MalformedEncoding,
            "ic-ratchet: count exceeds input"
        );
        Ok(n)
    }

    pub(crate) fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        let out = &self.data[self.pos..];
        self.pos = self.data.len();
        out
    }

    pub(crate) fn finish(&self) -> Result<()> {
        ensure!(
            self.pos == self.data.len(),
            MalformedEncoding,
            "ic-ratchet: trailing bytes"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_refusals() {
        let mut w = Writer::new();
        w.u8(1)
            .u16(2)
            .u32(3)
            .u64(4)
            .var(b"abc")
            .opt32(Some(&[9; 32]))
            .opt32(None)
            .opt(Some(&[7; 97]))
            .opt(None);
        let v = w.into_vec();
        let mut r = Reader::new(&v);
        assert_eq!(r.u8().unwrap(), 1);
        assert_eq!(r.u16().unwrap(), 2);
        assert_eq!(r.u32().unwrap(), 3);
        assert_eq!(r.u64().unwrap(), 4);
        assert_eq!(r.var().unwrap(), b"abc");
        assert_eq!(r.opt_vec(32).unwrap(), Some(alloc::vec![9; 32]));
        assert_eq!(r.opt_vec(32).unwrap(), None);
        assert_eq!(r.opt_vec(97).unwrap(), Some(alloc::vec![7; 97]));
        assert_eq!(r.opt_vec(97).unwrap(), None);
        r.finish().unwrap();

        // Every truncation is refused, never a panic.
        for cut in 0..v.len() {
            let mut r = Reader::new(&v[..cut]);
            let ok = (|| -> Result<()> {
                r.u8()?;
                r.u16()?;
                r.u32()?;
                r.u64()?;
                r.var()?;
                r.opt_vec(32)?;
                r.opt_vec(32)?;
                r.opt_vec(97)?;
                r.opt_vec(97)?;
                Ok(())
            })();
            assert!(ok.is_err(), "cut at {cut}");
        }
        // A length larger than the input, and a huge count.
        let mut r = Reader::new(&[0xff, 0xff, 0xff, 0xff, 1]);
        assert!(r.var().is_err());
        let mut r = Reader::new(&[0x7f, 0xff, 0xff, 0xff]);
        assert!(r.count(1).is_err());
    }
}
