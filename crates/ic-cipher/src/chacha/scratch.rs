//! Scratch arrays on the ChaCha20-Poly1305 short path, wiped when they leave scope.
//!
//! The short path's keystream holds the message's keystream and its Poly1305
//! key, both secret. Wiping them with a `zeroize` call at the end of a
//! function misses every return that comes before the call, and a mutation
//! that deletes the call passes every test, because no test can read a stack
//! buffer after its frame is gone. [`Scratch`] makes the wipe its `Drop`, so
//! it runs on every way out of the scope that holds it.
//!
//! The test build also records, at each drop, whether the array was clear
//! after the wipe. A `Drop` that does not wipe leaves keystream in place, and
//! the tests in `chacha.rs` fail on that.
//! Nothing here is compiled into a release build except the guard itself.

use core::ops::{Deref, DerefMut};

use ic_core::Zeroize;

/// A value that is wiped when the [`Scratch`] holding it is dropped.
pub(super) struct Scratch<T: Zeroize + Scrub>(T);

impl<T: Zeroize + Scrub> Scratch<T> {
    pub(super) fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T: Zeroize + Scrub> Deref for Scratch<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize + Scrub> DerefMut for Scratch<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize + Scrub> Drop for Scratch<T> {
    fn drop(&mut self) {
        self.0.zeroize();
        #[cfg(test)]
        probe::record(self.0.is_clear());
    }
}

/// The arrays a [`Scratch`] can hold. `is_clear` exists only for the probe.
pub(super) trait Scrub {
    #[cfg(test)]
    fn is_clear(&self) -> bool;
}

impl<const N: usize> Scrub for [u8; N] {
    #[cfg(test)]
    fn is_clear(&self) -> bool {
        self.iter().all(|&b| b == 0)
    }
}

impl<const N: usize> Scrub for [u32; N] {
    #[cfg(test)]
    fn is_clear(&self) -> bool {
        self.iter().all(|&w| w == 0)
    }
}

/// 8-byte-aligned scratch for a one-time Poly1305 key, wiped with direct
/// 64-bit volatile stores. Keeping alignment <= 16 avoids dynamic stack
/// realignment (`and rsp, -32`), freeing two GPRs in the short AEAD path.
#[repr(C, align(8))]
pub(super) struct PolyKeyBuf {
    pub(super) poly_key: [u8; 32],
}

impl PolyKeyBuf {
    #[inline(always)]
    pub(super) const fn zeroed() -> Self {
        Self {
            poly_key: [0u8; 32],
        }
    }
}

impl Zeroize for PolyKeyBuf {
    #[inline(always)]
    fn zeroize(&mut self) {
        let p = self.poly_key.as_mut_ptr().cast::<u64>();
        for i in 0..4 {
            // SAFETY: `PolyKeyBuf` is 32 bytes and 32-byte aligned, uniquely borrowed.
            unsafe { core::ptr::write_volatile(p.add(i), 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Scrub for PolyKeyBuf {
    #[cfg(test)]
    fn is_clear(&self) -> bool {
        self.poly_key.iter().all(|&b| b == 0)
    }
}

/// 8-byte-aligned scratch for the two-block short AEAD path: one-time
/// Poly1305 key (32 bytes) and block 1 keystream (64 bytes), wiped together
/// in twelve direct 64-bit volatile stores.
#[repr(C, align(8))]
pub(super) struct PairBuf {
    pub(super) poly_key: [u8; 32],
    pub(super) stream: [u8; 64],
}

impl PairBuf {
    #[inline(always)]
    pub(super) const fn zeroed() -> Self {
        Self {
            poly_key: [0u8; 32],
            stream: [0u8; 64],
        }
    }
}

impl Zeroize for PairBuf {
    #[inline(always)]
    fn zeroize(&mut self) {
        let pk = self.poly_key.as_mut_ptr().cast::<u64>();
        for i in 0..4 {
            // SAFETY: `poly_key` is 32 bytes, 32-byte aligned, uniquely borrowed.
            unsafe { core::ptr::write_volatile(pk.add(i), 0) };
        }
        let st = self.stream.as_mut_ptr().cast::<u64>();
        for i in 0..8 {
            // SAFETY: `stream` is 64 bytes, 32-byte aligned, uniquely borrowed.
            unsafe { core::ptr::write_volatile(st.add(i), 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Scrub for PairBuf {
    #[cfg(test)]
    fn is_clear(&self) -> bool {
        self.poly_key.iter().all(|&b| b == 0) && self.stream.iter().all(|&b| b == 0)
    }
}

/// 8-byte-aligned scratch for the four-block short AEAD path: one-time
/// Poly1305 key (32 bytes) and blocks 1..=3 keystream (192 bytes).
#[repr(C, align(8))]
pub(super) struct QuadBuf {
    pub(super) stream: [u8; 192],
    pub(super) poly_key: [u8; 32],
}

impl QuadBuf {
    #[inline(always)]
    pub(super) const fn zeroed() -> Self {
        Self {
            stream: [0u8; 192],
            poly_key: [0u8; 32],
        }
    }
}

impl Zeroize for QuadBuf {
    #[inline(always)]
    fn zeroize(&mut self) {
        let st = self.stream.as_mut_ptr().cast::<u64>();
        for i in 0..24 {
            // SAFETY: `stream` is 192 bytes, 64-byte aligned, uniquely borrowed.
            unsafe { core::ptr::write_volatile(st.add(i), 0) };
        }
        let pk = self.poly_key.as_mut_ptr().cast::<u64>();
        for i in 0..4 {
            // SAFETY: `poly_key` is 32 bytes, 64-byte aligned, uniquely borrowed.
            unsafe { core::ptr::write_volatile(pk.add(i), 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Scrub for QuadBuf {
    #[cfg(test)]
    fn is_clear(&self) -> bool {
        self.stream.iter().all(|&b| b == 0) && self.poly_key.iter().all(|&b| b == 0)
    }
}

impl Scrub for super::avx2::Words {
    #[cfg(test)]
    fn is_clear(&self) -> bool {
        self.0.iter().flatten().all(|&w| w == 0)
    }
}

/// Test-only record of every [`Scratch`] drop on this thread.
#[cfg(test)]
pub(super) mod probe {
    use core::cell::Cell;

    thread_local! {
        static DROPS: Cell<usize> = const { Cell::new(0) };
        static DIRTY: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn record(clear: bool) {
        DROPS.with(|c| c.set(c.get() + 1));
        if !clear {
            DIRTY.with(|c| c.set(c.get() + 1));
        }
    }

    /// Clears the record. Call at the start of a test.
    pub(crate) fn reset() {
        DROPS.with(|c| c.set(0));
        DIRTY.with(|c| c.set(0));
    }

    /// `(drops, drops that found their array not clear)` since [`reset`].
    pub(crate) fn snapshot() -> (usize, usize) {
        (DROPS.with(Cell::get), DIRTY.with(Cell::get))
    }
}
