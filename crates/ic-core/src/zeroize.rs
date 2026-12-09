//! Secret erasure.
//!
//! [`Zeroizing`] wipes its contents on drop using volatile writes plus a
//! compiler fence, so the erasure survives optimization. This is the mechanism
//! behind the FIPS 140-3 zeroisation requirement for CSPs held in memory.

use core::mem::MaybeUninit;
use core::sync::atomic::{compiler_fence, Ordering};

/// Types whose in-memory representation can be securely erased.
pub trait Zeroize {
    /// Overwrite `self` with zeroes using non-elidable volatile writes.
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    /// Eight bytes per volatile store, then the tail a byte at a time.
    ///
    /// A volatile store of a `[u8; 8]` is exactly as non-elidable as eight
    /// volatile byte stores, and is one store rather than eight. That matters
    /// because wipes are on hot paths: every SHA-2 state wipes its buffered
    /// block when dropped, and HMAC drops two per tag, so byte-at-a-time
    /// wiping was a measurable share of a short HMAC. `[u8; 8]` has the
    /// alignment of `u8`, so the pointer cast needs nothing a byte slice
    /// does not already guarantee, and no temporary larger than eight bytes
    /// is involved -- which a single store of the whole array would need.
    ///
    /// Indexed rather than `chunks_exact_mut(8)`: in unoptimised builds,
    /// `ChunksExactMut::into_remainder` moves the 40-byte iterator by value
    /// through `memcpy`, and Android bionic's 40-byte `memcpy` loads its
    /// overlapping tail (ending in `chunk_size = 8`) into `xmm2`, dirtying
    /// `xmm2` when a byte-slice wipe runs on drop after `vregs::Wipe`.
    fn zeroize(&mut self) {
        let len = self.len();
        let p = self.as_mut_ptr();
        let mut i = 0;
        while i + 8 <= len {
            // SAFETY: `i + 8 <= len`, so these eight bytes lie inside `self`,
            // and `[u8; 8]` has alignment 1.
            unsafe { core::ptr::write_volatile(p.add(i).cast::<[u8; 8]>(), [0u8; 8]) };
            i += 8;
        }
        while i < len {
            // SAFETY: `i < len`, so `p.add(i)` is a valid, uniquely-borrowed
            // byte inside `self`.
            unsafe { core::ptr::write_volatile(p.add(i), 0) };
            i += 1;
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Zeroize for [u32] {
    fn zeroize(&mut self) {
        for w in self.iter_mut() {
            // SAFETY: `w` is a valid, aligned, uniquely-borrowed `u32`.
            unsafe { core::ptr::write_volatile(w, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Zeroize for [u64] {
    fn zeroize(&mut self) {
        for w in self.iter_mut() {
            // SAFETY: `w` is a valid, aligned, uniquely-borrowed `u64`.
            unsafe { core::ptr::write_volatile(w, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Signed coefficient arrays (ML-KEM's are `i16`, ML-DSA's `i32`) through
/// the same non-elidable store the stack scrub uses: one `rep stosb` on
/// x86-64, sixteen-byte volatile stores elsewhere, then the fence. A
/// polynomial is 512 or 1024 bytes and a scheme wipes dozens per call:
/// through the eight-byte volatile stores of the `[u8]` wipe, ML-KEM-768
/// decapsulation took a median 6.16 us against 5.38 us with the plain-store
/// loop it replaced (which the compiler turned into `memset`, or removed),
/// and through the string store 5.71 us, inside that run's spread
/// (2026-12-03, six alternating rounds). Every bit pattern is a valid
/// integer, so the zero bytes are valid coefficients.
impl Zeroize for [i16] {
    fn zeroize(&mut self) {
        // SAFETY: the slice is `size_of_val(self)` initialised bytes,
        // uniquely borrowed for the call.
        unsafe { wipe_raw(self.as_mut_ptr().cast::<u8>(), core::mem::size_of_val(self)) };
    }
}

impl Zeroize for [i32] {
    fn zeroize(&mut self) {
        // SAFETY: as for `[i16]`.
        unsafe { wipe_raw(self.as_mut_ptr().cast::<u8>(), core::mem::size_of_val(self)) };
    }
}

/// Entries of Z_(2^16), as FrodoKEM holds them, through the same store as
/// `[i16]`.
impl Zeroize for [u16] {
    fn zeroize(&mut self) {
        // SAFETY: as for `[i16]`.
        unsafe { wipe_raw(self.as_mut_ptr().cast::<u8>(), core::mem::size_of_val(self)) };
    }
}

#[cfg(feature = "std")]
impl Zeroize for std::vec::Vec<u8> {
    /// The vector's bytes, through the slice wipe. The length and capacity
    /// are left as they are; only the contents are secret.
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl<const N: usize> Zeroize for [u32; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl<const N: usize> Zeroize for [u64; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl<const N: usize> Zeroize for [i16; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl<const N: usize> Zeroize for [i32; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl<const N: usize> Zeroize for [u16; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

/// Overwrites the `N` bytes of stack directly below the caller's frame, at the
/// point of the call, with zeros. Best effort; defence in depth.
///
/// Call it from a function `C` after a deeper call chain below `C` has
/// returned. Those callees' frames were allocated at the stack pointer `C` had
/// when it made its call, so the dead frames lie where `stack_scrub` now
/// lives: its own local buffer sits in the `N` bytes (plus its return address
/// and any alignment) immediately below `C`'s stack pointer, and the volatile
/// stores zero it. The idea is libsodium's `sodium_stackzero`.
///
/// What it guarantees: the buffer's `N` bytes are written with non-elidable
/// volatile stores and then a compiler fence, so they are zero when the
/// function returns, whatever the optimiser would otherwise do with a buffer
/// that is never read.
///
/// What it does not guarantee:
///
/// - It reaches only the `N` bytes below the caller. A dead frame deeper than
///   `N` keeps its bytes. `N` must cover the deepest path from the caller
///   that could have held the secret, with margin.
/// - It relies on the dead frames having been in that region. A frame placed
///   elsewhere (another caller's stack, a heap copy) is not reached.
/// - It cannot reach registers. A secret left in a vector or general register
///   is untouched.
/// - It is not a proof that no copy exists. Only the stack region the callees
///   used is cleared; a copy the caller made, or one in a spill slot that a
///   later call overwrote with other data, is not something this can see.
///
/// It is a hardening measure against later disclosure of dead stack memory.
/// It is not a constant-time property and does not change any result.
#[inline(never)]
pub fn stack_scrub<const N: usize>() {
    let mut buf = MaybeUninit::<[u8; N]>::uninit();
    // SAFETY: `buf` is `N` bytes of writable storage owned by this frame, and
    // the pointer is valid for `N` bytes for the length of the call.
    unsafe { wipe_raw(buf.as_mut_ptr().cast::<u8>(), N) };
    // The buffer is never read. Its stores are assembly or volatile, so they
    // are not removed as dead, and the fence keeps them ordered before the
    // return.
}

/// An `Option<T>` whose bytes are wiped when it drops: storage for a value
/// built in place and then moved out.
///
/// A move is a copy: [`Option::take`] hands the value on and leaves its bytes
/// where they were, in memory no drop reaches. A value built here through
/// [`WipedSlot::slot`] -- an HPKE context keyed in a setup's own frame, say
/// -- and then returned by value with [`WipedSlot::take`] leaves no copy here:
/// when the slot drops, after the return value has been written, whatever it
/// still holds is dropped and every one of its bytes is overwritten (`rep
/// stosb` on x86-64, volatile stores elsewhere). What the value passes
/// through on its way to the caller is the compiler's choice, and is
/// measured, not promised (docs/CONSTANT_TIME.md, "Keyed in place").
///
/// ```
/// use ic_core::WipedSlot;
/// fn build() -> Option<[u8; 32]> {
///     let mut slot = WipedSlot::new();
///     *slot.slot() = Some([0x42; 32]);
///     // Moved into the return value; the slot's bytes are wiped as it drops.
///     slot.take()
/// }
/// assert_eq!(build(), Some([0x42; 32]));
/// ```
pub struct WipedSlot<T>(Option<T>);

impl<T> WipedSlot<T> {
    /// An empty slot.
    pub const fn new() -> Self {
        Self(None)
    }

    /// The slot itself, to build a value in place.
    pub fn slot(&mut self) -> &mut Option<T> {
        &mut self.0
    }

    /// The value, moved out and the slot left empty; the bytes it leaves
    /// are wiped when the slot drops. Inlined even unoptimised, so that the
    /// move is a copy in the caller's frame: `Option::take` is a chain of
    /// calls below it there, each holding a copy of the value.
    #[inline(always)]
    pub fn take(&mut self) -> Option<T> {
        let p: *mut Option<T> = &mut self.0;
        // SAFETY: `p` is valid, aligned and points to an initialised
        // `Option<T>`, exclusively borrowed. The read moves the value out and
        // the write puts a valid `None` in its place without dropping it, so
        // the value is owned once, by the caller.
        unsafe {
            let value = core::ptr::read(p);
            core::ptr::write(p, None);
            value
        }
    }
}

impl<T> Default for WipedSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for WipedSlot<T> {
    fn drop(&mut self) {
        // Drop what is still here first: its own drop wipes it if its type
        // does. Then the bytes, which still hold whatever was moved out.
        self.0 = None;
        let p: *mut Option<T> = &mut self.0;
        // SAFETY: `p` is valid for writes of `size_of::<Option<T>>()` bytes,
        // the whole of `self.0`, exclusively borrowed. The bytes are not a
        // valid `Option<T>` between the wipe and the write below, and nothing
        // reads them as one in between: the write puts a valid `None` there
        // without reading or dropping what it replaces, so the field's own
        // drop, which follows, sees `None`.
        unsafe {
            wipe_raw(p.cast::<u8>(), core::mem::size_of::<Option<T>>());
            core::ptr::write(p, None);
        }
    }
}

/// Writes zeros over `n` bytes at `p`, then fences: with `rep stosb` on
/// x86-64, with volatile stores elsewhere.
///
/// # Safety
///
/// `p` must be valid for writes of `n` bytes for the duration of the call.
#[inline(always)]
unsafe fn wipe_raw(p: *mut u8, n: usize) {
    // One string store. The block is opaque to the optimiser, which must
    // assume it writes through the pointer it is given, so it is no more
    // removable than a volatile store. It is not a loop of stores either:
    // the processor's fast-string microcode writes whole cache lines at a
    // time, and a 16 KiB scrub took 66 ns against 316-342 ns for the 16-byte
    // volatile stores below, on the Zen 5 part the stack scrub was measured
    // on (2026-12-03). Its timing depends on `n` and the alignment of `p`,
    // never on the bytes it overwrites.
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: the caller guarantees `p` is valid for writes of `n` bytes,
        // which is exactly the range `rep stosb` writes with the direction
        // flag clear, as the Rust ABI keeps it at an `asm!` block. It touches
        // no stack and leaves the flags as they were.
        unsafe {
            core::arch::asm!(
                "rep stosb",
                inout("rcx") n => _,
                inout("rdi") p => _,
                in("al") 0u8,
                options(nostack, preserves_flags),
            );
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        // Sixteen bytes per volatile store, which is one 128-bit store on
        // every other target this builds for, so a 32 KiB scrub is 2048
        // stores, not 4096.
        let mut i = 0;
        while i + 16 <= n {
            // SAFETY: `i + 16 <= n`, so these sixteen bytes lie inside the `n`
            // bytes the caller promised; `[u8; 16]` has alignment 1.
            unsafe { core::ptr::write_volatile(p.add(i).cast::<[u8; 16]>(), [0u8; 16]) };
            i += 16;
        }
        while i + 8 <= n {
            // SAFETY: `i + 8 <= n`, as above.
            unsafe { core::ptr::write_volatile(p.add(i).cast::<[u8; 8]>(), [0u8; 8]) };
            i += 8;
        }
        while i < n {
            // SAFETY: `i < n`, inside the caller's `n` bytes.
            unsafe { core::ptr::write_volatile(p.add(i), 0) };
            i += 1;
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// A wrapper that zeroizes its contents when dropped.
///
/// ```
/// use ic_core::Zeroizing;
/// let mut key = Zeroizing::new([0u8; 32]);
/// key[0] = 0x42;
/// assert_eq!(key[0], 0x42);
/// // `key` is wiped when it leaves scope.
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zeroizing<T: Zeroize>(T);

impl<T: Zeroize> Zeroizing<T> {
    /// Wrap a value so it is erased on drop.
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Borrow the protected value.
    pub fn get(&self) -> &T {
        &self.0
    }

    /// Mutably borrow the protected value.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> core::ops::Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> core::ops::DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_are_wiped() {
        let mut buf = [1u8, 2, 3, 4];
        buf.zeroize();
        assert_eq!(buf, [0, 0, 0, 0]);
    }

    #[test]
    fn zeroizing_derefs() {
        let mut z = Zeroizing::new([7u8; 8]);
        assert_eq!(z[0], 7);
        z[0] = 9;
        assert_eq!(z.get()[0], 9);
    }

    #[test]
    fn eight_byte_chunks_and_the_tail_are_wiped_and_nothing_else() {
        // Two whole chunks and a three-byte tail, inside a larger array whose
        // bytes either side must survive: a chunked wipe that overran its
        // slice would zero them.
        let mut buf = [0xa5u8; 32];
        buf[5..24].zeroize();
        assert_eq!(&buf[..5], &[0xa5; 5]);
        assert_eq!(&buf[5..24], &[0u8; 19]);
        assert_eq!(&buf[24..], &[0xa5; 8]);
        for len in 0..=17 {
            let mut v = [0xffu8; 17];
            v[..len].zeroize();
            assert!(v[..len].iter().all(|&b| b == 0), "length {len}");
            assert!(v[len..].iter().all(|&b| b == 0xff), "length {len}");
        }
    }

    #[test]
    fn raw_wipe_zeroes_exactly_its_range() {
        // Every length up to two chunks and a tail, then lengths around the
        // sizes the scrubs use, inside a buffer whose bytes either side must
        // survive, at two different alignments. If the stores
        // were removed the range would keep its pattern and this would fail.
        let lengths = (0..=19).chain([63, 64, 65, 4095, 4096, 4097, 16384, 32768]);
        for (n, skew) in lengths.flat_map(|n| [(n, 2), (n, 33)]) {
            let mut whole = [0xa5u8; 32768 + 36];
            let buf = &mut whole[..skew + n + 3];
            // SAFETY: `buf` is `skew + n + 3` valid bytes, so the range
            // `skew..skew + n` lies inside it.
            unsafe { wipe_raw(buf.as_mut_ptr().add(skew), n) };
            let buf = &buf[skew - 2..];
            assert!(
                buf[..2].iter().all(|&b| b == 0xa5),
                "length {n}: leading guard"
            );
            assert!(
                buf[2..2 + n].iter().all(|&b| b == 0),
                "length {n}: range not zeroed"
            );
            assert!(
                buf[2 + n..].iter().all(|&b| b == 0xa5),
                "length {n}: trailing guard"
            );
        }
    }

    #[test]
    fn stack_scrub_returns_at_several_sizes() {
        // Its effect is on the stack below this frame, which no safe test can
        // read. This checks that each size compiles and returns.
        stack_scrub::<0>();
        stack_scrub::<7>();
        stack_scrub::<4096>();
    }

    #[test]
    fn word_slices_are_wiped() {
        let mut w = [0xDEAD_BEEFu32; 4];
        w.zeroize();
        assert_eq!(w, [0u32; 4]);
        let mut q = [0xDEAD_BEEF_CAFE_F00Du64; 2];
        q.zeroize();
        assert_eq!(q, [0u64; 2]);
        let mut h = [0xBEEFu16; 5];
        h.zeroize();
        assert_eq!(h, [0u16; 5]);
    }

    #[test]
    fn signed_coefficient_slices_are_wiped_and_nothing_else() {
        // Zero to nine coefficients, 0 to 18 bytes of `i16` and 0 to 36 of
        // `i32`, inside a guard of
        // sentinels that must survive: the byte count, not the element count,
        // is what reaches the store.
        for n in 0..=9usize {
            let mut h = [-1234i16; 11];
            h[1..1 + n].zeroize();
            assert_eq!(h[0], -1234);
            assert!(h[1..1 + n].iter().all(|&c| c == 0));
            assert!(h[1 + n..].iter().all(|&c| c == -1234));
            let mut w = [-0x0765_4321i32; 11];
            w[1..1 + n].zeroize();
            assert_eq!(w[0], -0x0765_4321);
            assert!(w[1..1 + n].iter().all(|&c| c == 0));
            assert!(w[1 + n..].iter().all(|&c| c == -0x0765_4321));
        }
        let mut a = [i16::MIN; 256];
        a.zeroize();
        assert_eq!(a, [0i16; 256]);
        let mut b = [i32::MIN; 256];
        b.zeroize();
        assert_eq!(b, [0i32; 256]);
    }
}
