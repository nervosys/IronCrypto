//! RFC 8439 ChaCha20, Poly1305, and the ChaCha20-Poly1305 AEAD; and
//! XChaCha20-Poly1305, the same AEAD with a 192-bit nonce.
//!
//! **Not FIPS-approved.** These are included because they are the right answer
//! on hardware without AES acceleration, and because interoperating with TLS
//! 1.3, WireGuard, and age requires them. The ontology marks the whole family
//! `fips_status: NotApproved`, and `ic-fips` refuses to construct them while
//! the module is in approved mode.

use ic_core::traits::internal::Mac;

use ic_core::traits::{Aead, Algorithm, RandomSource, SelfTest};
use ic_core::{ensure, Result, Zeroize};

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The twenty ChaCha rounds, in place, without adding the input back.
#[inline(always)]
fn rounds(working: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column rounds.
        quarter_round(working, 0, 4, 8, 12);
        quarter_round(working, 1, 5, 9, 13);
        quarter_round(working, 2, 6, 10, 14);
        quarter_round(working, 3, 7, 11, 15);
        // Diagonal rounds.
        quarter_round(working, 0, 5, 10, 15);
        quarter_round(working, 1, 6, 11, 12);
        quarter_round(working, 2, 7, 8, 13);
        quarter_round(working, 3, 4, 9, 14);
    }
}

/// HChaCha20 (draft-irtf-cfrg-xchacha-03 section 2.2): a subkey from a key
/// and a 128-bit nonce.
///
/// The state is ChaCha20's with the counter and nonce words replaced by the
/// four words of `nonce`. After the rounds, and without adding the input
/// back, the first row and the last are the subkey.
fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        state[4 + i] =
            u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    for i in 0..4 {
        state[12 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }
    rounds(&mut state);
    let mut subkey = [0u8; 32];
    for i in 0..4 {
        subkey[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
        subkey[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&state[12 + i].to_le_bytes());
    }
    state.zeroize();
    subkey
}

/// Produce one 64-byte ChaCha20 keystream block.
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8; 64]) {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        state[4 + i] =
            u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let mut working = state;
    rounds(&mut working);
    for i in 0..16 {
        let v = working[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    working.zeroize();
    state.zeroize();
}

// The x86-64 backends, selected by `std`'s run-time detection. The AVX-512
// keystream and the AVX2 Poly1305 are also compiled for `ct-probes`, whose
// harness reads them.
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) mod avx2;
// Poly1305 in radix 2^64, for the AEAD's short messages. Pure Rust and no
// detection, so on every x86-64 build.
#[cfg(target_arch = "x86_64")]
pub(crate) mod poly64;
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) mod poly_avx2;
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) mod poly_ifma;
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) mod zmm;
// The guard the short path holds its keystream and Poly1305 key in, so that
// the wipe is their `Drop` and cannot be skipped by a return.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
mod scratch;
#[cfg(all(target_arch = "x86_64", feature = "std"))]
use scratch::Scratch;

/// Ask once per process whether every feature named is present, and cache
/// the answer; see the SHA-256 dispatch for why.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
macro_rules! cached_detect {
    ($($f:tt),+) => {{
        use core::sync::atomic::{AtomicU8, Ordering};
        static CACHED: AtomicU8 = AtomicU8::new(0);
        match CACHED.load(Ordering::Relaxed) {
            1 => true,
            2 => false,
            _ => {
                let have = true $(&& std::is_x86_feature_detected!($f))+;
                CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
                have
            }
        }
    }};
}

/// Whether this CPU has AVX2.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn avx2() -> bool {
    cached_detect!("avx2")
}

/// Whether this CPU has AVX-512F, which the sixteen-block kernel needs. `std`'s
/// detection also confirms that the OS saves the `zmm` state.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn zmm_available() -> bool {
    // `--cfg ic_no_avx512` reports this false, for measuring the AVX2 paths.
    !cfg!(ic_no_avx512) && cached_detect!("avx512f")
}

/// Whether this CPU has AVX2, BMI2 and ADX, enabling `mulx`/`adcx`/`adox`
/// in the short path's radix-2^64 Poly1305 and VEX prologue/XORs.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[inline(always)]
fn avx2_bmi2_adx() -> bool {
    #[cold]
    #[inline(never)]
    fn init(slot: &core::sync::atomic::AtomicU8) -> bool {
        let have = std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("bmi2")
            && std::is_x86_feature_detected!("adx");
        slot.store(u8::from(!have) + 1, core::sync::atomic::Ordering::Relaxed);
        have
    }
    static CACHED: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    match CACHED.load(core::sync::atomic::Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => init(&CACHED),
    }
}

/// Whether this CPU has AVX-512F and AVX-512VL, which the two-block `vprold`
/// short kernel uses on 256-bit registers.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[inline(always)]
fn avx512vl() -> bool {
    #[cold]
    #[inline(never)]
    fn init(slot: &core::sync::atomic::AtomicU8) -> bool {
        let have = !cfg!(ic_no_avx512)
            && std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512vl");
        slot.store(u8::from(!have) + 1, core::sync::atomic::Ordering::Relaxed);
        have
    }
    static CACHED: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    match CACHED.load(core::sync::atomic::Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => init(&CACHED),
    }
}

/// Whether this CPU has AVX-512F and AVX-512 IFMA, which the eight-lane
/// Poly1305 needs.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn ifma() -> bool {
    // `--cfg ic_no_avx512` reports this false, for measuring the AVX2 paths.
    !cfg!(ic_no_avx512) && cached_detect!("avx512f", "avx512ifma")
}

/// Which kernels may absorb the bulk of a Poly1305 input. `update` takes the
/// fastest this CPU has; the tests name each, so that a CPU with IFMA still
/// checks the AVX2 path against the serial one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolyPath {
    /// Four blocks at a time in scalar code, then one at a time.
    Scalar,
    /// The four-lane AVX2 path, then the scalar one.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    Avx2,
    /// The eight-lane IFMA path, then AVX2 and scalar.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    Ifma,
}

impl PolyPath {
    /// The fastest path this CPU has.
    fn best() -> PolyPath {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        {
            if ifma() {
                return PolyPath::Ifma;
            }
            if avx2() {
                return PolyPath::Avx2;
            }
        }
        PolyPath::Scalar
    }
}

/// Which keystream kernel runs the bulk of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    /// One block at a time, everywhere.
    Portable,
    /// Eight blocks at a time on AVX2, then the portable path.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    Avx2,
    /// Sixteen blocks at a time on AVX-512F, then AVX2, then portable.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    Zmm,
}

/// The fastest kernel this CPU has.
fn best_backend() -> Backend {
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    {
        if zmm_available() && avx2() {
            return Backend::Zmm;
        }
        if avx2() {
            return Backend::Avx2;
        }
    }
    Backend::Portable
}

/// XOR `data` with the ChaCha20 keystream, starting at `counter`.
pub fn chacha20_xor(key: &[u8], nonce: &[u8], counter: u32, data: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        key.len() == 32,
        InvalidLength,
        "chacha20 key must be 32 bytes"
    );
    ensure!(
        nonce.len() == 12,
        InvalidLength,
        "chacha20 nonce must be 12 bytes"
    );
    let mut k = [0u8; 32];
    k.copy_from_slice(key);
    let mut n = [0u8; 12];
    n.copy_from_slice(nonce);
    let result = xor_keystream(best_backend(), &k, &n, counter, data);
    k.zeroize();
    result
}

/// The keystream XOR behind [`chacha20_xor`] and the AEAD, on `backend`.
///
/// Refuses, before touching `data`, a message whose blocks would run the
/// 32-bit counter past its last value. The wide kernels rely on that: they
/// step the counter sixteen or eight blocks at a time and must not step over
/// the boundary. (They used to be guarded by a check made in 64 bits that
/// could never fail, so a message crossing the boundary wrapped the counter
/// in the AVX2 path and reused keystream, where the portable path stopped
/// with an error halfway through. Now every path refuses the whole message.)
fn xor_keystream(
    backend: Backend,
    k: &[u8; 32],
    n: &[u8; 12],
    counter: u32,
    data: &mut [u8],
) -> Result<()> {
    let blocks = (data.len() as u64).div_ceil(64);
    ensure!(
        u64::from(counter) + blocks <= 1 << 32,
        CounterExhausted,
        "chacha20 block counter"
    );
    // The vector backends leave keystream and key-derived state rows in the
    // vector registers; cleared once per message, on every way out
    // (`ic_core::vregs`). The AVX-512 group clears its own as well.
    let _wipe = ic_core::vregs::Wipe::new();
    let _ = backend;
    #[allow(unused_mut)]
    let (mut data, mut counter) = (data, counter);

    // Sixteen blocks at a time where the CPU has AVX-512F.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if backend == Backend::Zmm && data.len() > ZMM_TAIL_MIN {
        let mut start = zmm::Start::zeroed();
        start.fill(k, n, counter);
        let whole = data.len() / zmm::STRIDE * zmm::STRIDE;
        let (head, rest) = data.split_at_mut(whole);
        if whole > 0 {
            // SAFETY: `Backend::Zmm` is chosen only where `zmm_available()`
            // confirmed AVX-512F, and `head` is a nonzero whole number of
            // groups.
            unsafe { zmm::groups(&start, counter, head) };
            counter = counter.wrapping_add((whole / 64) as u32);
        }
        // A tail of more than two blocks as one more group, through a
        // scratch buffer, rather than on AVX2: one sixteen-block group costs
        // less than two of the AVX2 kernel's pairs, whose rounds are one
        // dependent chain. The blocks past the message are computed and not
        // used; their counters may wrap, which is harmless because the check
        // above has bounded every block that is used.
        if rest.len() > ZMM_TAIL_MIN {
            let mut ks = Scratch::new([0u8; zmm::STRIDE]);
            // SAFETY: as above; `ks` is one group.
            unsafe { zmm::groups(&start, counter, &mut ks[..]) };
            for (d, k) in rest.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
            return Ok(());
        }
        data = rest;
    }

    // Eight at a time on AVX2: the whole message there, the tail here.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if backend != Backend::Portable && data.len() >= avx2::STRIDE {
        let whole = data.len() / avx2::STRIDE * avx2::STRIDE;
        let (head, rest) = data.split_at_mut(whole);
        // SAFETY: both wide backends are chosen only where `avx2()`
        // confirmed AVX2, and `head` is a nonzero whole number of groups.
        unsafe { avx2_groups(k, n, counter, head) };
        counter = counter.wrapping_add((whole / 64) as u32);
        data = rest;
    }

    // What is left, under eight blocks, two or four at a time on AVX2 -- but
    // a last single block by the block function, which is the faster for
    // one: the pair kernel's twenty rounds are one dependent chain of vector
    // operations, the block function's four chains of scalar ones. The
    // kernel computes whole pairs; a block past the message is computed and
    // not used, and its counter may wrap, which is harmless because the
    // check above has bounded every block that is used.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if backend != Backend::Portable && data.len() > 64 {
        // SAFETY: both wide backends are chosen only where `avx2()`
        // confirmed AVX2.
        unsafe { avx2_tail(k, n, counter, data) };
        return Ok(());
    }

    // What is left one block at a time; on the portable backend, all of it.
    let mut block = [0u8; 64];
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        chacha20_block(k, counter.wrapping_add(i as u32), n, &mut block);
        for (d, b) in chunk.iter_mut().zip(block.iter()) {
            *d ^= b;
        }
    }
    block.zeroize();
    Ok(())
}

/// The whole groups of [`xor_keystream`] on AVX2, by the eight-block
/// kernel, and then the scrub of the dead stack below.
///
/// The kernel spills its starting rows -- eight copies of each key word --
/// and rows of keystream and round state to its own frame, which nothing
/// wipes; under `-C target-cpu=x86-64-v3` with fat LTO, LLVM also promotes
/// `eight_blocks`' `key: &[u8; 32]` to pass by value, leaving a 32-byte key
/// copy in the loop's frame. Both frames live inside
/// [`avx2_groups_unscrubbed`] strictly below this wrapper, and are
/// overwritten once per message ([`EIGHT_SCRUB`]). The AVX-512 and pair
/// kernels leave none. Out of line, as [`avx2_tail`] is: with the loop and
/// the scrub's call written into `xor_keystream`, the AVX-512 backend's
/// keystream, which runs neither, measured about 20 ns slower at 512 bytes
/// and 1 KiB.
///
/// # Safety
///
/// The CPU must support AVX2. `data.len()` must be a multiple of
/// `avx2::STRIDE`.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[inline(never)]
unsafe fn avx2_groups(k: &[u8; 32], n: &[u8; 12], counter: u32, data: &mut [u8]) {
    // SAFETY: AVX2 and `data.len()` a multiple of `avx2::STRIDE`, as the
    // caller guarantees.
    unsafe { avx2_groups_unscrubbed(k, n, counter, data) };
    ic_core::stack_scrub::<EIGHT_SCRUB>();
}

/// [`avx2_groups`] before its scrub: the eight-block loop and the kernel's
/// frame both lie below the wrapper's stack pointer, where the scrub reaches.
///
/// # Safety
///
/// The CPU must support AVX2. `data.len()` must be a multiple of
/// `avx2::STRIDE`.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[inline(never)]
unsafe fn avx2_groups_unscrubbed(k: &[u8; 32], n: &[u8; 12], mut counter: u32, data: &mut [u8]) {
    // Keep `k` a pointer across this call boundary and its wrapper's. Under
    // `-C target-cpu=x86-64-v3` with fat LTO, LLVM promoted `k: &[u8; 32]` on
    // internal callers to pass by value (a single 32-byte `ymm` copy), leaving
    // unscrubbed copies of the key in `xor_keystream`'s and `avx2_groups`'
    // frames above the scrub.
    let k = core::hint::black_box(k);
    // The kernel's keystream passes through this array on its way to
    // the message; it is wiped once, when the message is done, not per
    // group.
    let mut words = Scratch::new(avx2::Words::new());
    for group in data.chunks_exact_mut(avx2::STRIDE) {
        // SAFETY: AVX2, as the caller guarantees, and the slice is
        // exactly STRIDE bytes.
        unsafe { avx2::eight_blocks(k, n, counter, group, &mut words) };
        counter = counter.wrapping_add(avx2::LANES as u32);
    }
}

/// Bytes of stack below [`avx2_groups`] scrubbed after
/// [`avx2_groups_unscrubbed`], where the loop's frame and
/// `avx2::eight_blocks`' frame lay. The loop's frame holds `words` (512 bytes
/// plus saves and any promoted key copy) and `eight_blocks`' frame holds its
/// spilled starting rows, keystream and round state (552 bytes on SysV, 840
/// bytes on Windows x64 with callee-saved `xmm6`..`xmm15`); together roughly
/// 1.1 to 1.6 KiB below [`avx2_groups`], so 2 KiB covers both with margin.
/// Scrubbed here rather than from [`chacha20_xor`], whose stack pointer is
/// `xor_keystream`'s frame higher (requiring 4 KiB).
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const EIGHT_SCRUB: usize = 2048;

/// The longest tail [`xor_keystream`] leaves to the AVX2 kernels on the
/// AVX-512 backend; a longer one is computed as a whole sixteen-block group.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const ZMM_TAIL_MIN: usize = 128;

/// The tail of [`xor_keystream`] on AVX2, under eight blocks: four blocks at
/// a time, then two. Out of line, so that the bulk path around it compiles as
/// it did before it existed.
///
/// # Safety
///
/// The CPU must support AVX2.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[inline(never)]
unsafe fn avx2_tail(k: &[u8; 32], n: &[u8; 12], mut counter: u32, data: &mut [u8]) {
    let mut ks = [0u8; 256];
    let mut used = 128;
    for chunk in data.chunks_mut(256) {
        let pairs = if chunk.len() > 128 {
            used = 256;
            avx2::Pairs::Two
        } else {
            avx2::Pairs::One
        };
        // SAFETY: AVX2, as the caller guarantees.
        unsafe { avx2::short_blocks(k, n, counter, pairs, &mut ks) };
        for (d, b) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= b;
        }
        counter = counter.wrapping_add(4);
    }
    ks[..used].zeroize();
}

/// RFC 8439 Poly1305 one-time authenticator.
///
/// Every key must be used for exactly one message. Reuse reveals the key.
#[derive(Clone)]
pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    /// `r^2`, `r^3`, `r^4`, for absorbing four blocks at a time.
    ///
    /// Poly1305 is a Horner evaluation -- `h = (h + m) * r` -- so each block
    /// waits on the one before it, exactly as GHASH does. The same identity
    /// unrolls it:
    ///
    /// ```text
    /// h' = (h + m0)*r^4  +  m1*r^3  +  m2*r^2  +  m3*r
    /// ```
    ///
    /// Four independent products rather than four dependent ones. It also
    /// reduces once instead of four times: the products are summed while still
    /// unreduced, which the limb bounds allow, so the carry chain runs once per
    /// group rather than once per block.
    powers: [[u32; 5]; 3],
    acc: [u32; 5],
    buf: [u8; 16],
    buffered: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
        for p in &mut self.powers {
            p.zeroize();
        }
        self.acc.zeroize();
        self.buf.zeroize();
    }
}

impl Algorithm for Poly1305 {
    const ID: &'static str = "poly1305";
    const NAME: &'static str = "Poly1305";
}

impl Poly1305 {
    /// Absorb one block. Blocks shorter than 16 bytes are the final block and
    /// get an explicit 0x01 terminator instead of the implicit 2^128 bit.
    fn absorb_block(&mut self, block: &[u8]) {
        let mut b = [0u8; 16];
        b[..block.len()].copy_from_slice(block);
        let pad = if block.len() < 16 {
            b[block.len()] = 1;
            0
        } else {
            1 << 24
        };

        let t0 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let t1 = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        let t2 = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
        let t3 = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);

        self.acc[0] += t0 & 0x3ff_ffff;
        self.acc[1] += ((t0 >> 26) | (t1 << 6)) & 0x3ff_ffff;
        self.acc[2] += ((t1 >> 20) | (t2 << 12)) & 0x3ff_ffff;
        self.acc[3] += ((t2 >> 14) | (t3 << 18)) & 0x3ff_ffff;
        self.acc[4] += (t3 >> 8) | pad;

        self.multiply_by_r();
    }

    fn multiply_by_r(&mut self) {
        self.acc = reduce(mul_unreduced(self.acc, self.r, five_times(self.r)));
    }

    /// `update`, with the bulk of `data` on `path`.
    fn update_on(&mut self, mut data: &[u8], path: PolyPath) {
        if data.is_empty() {
            return;
        }
        if self.buffered > 0 {
            let take = core::cmp::min(16 - self.buffered, data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < 16 {
                return;
            }
            let block = self.buf;
            self.absorb_block(&block);
            self.buffered = 0;
        }
        let _ = path;
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if path == PolyPath::Ifma && data.len() >= POLY_IFMA_MIN {
            let whole = data.len() & !(poly_ifma::STRIDE - 1);
            // The kernel multiplies by powers of `r` with `vpmadd52luq` and
            // `vpmadd52huq`, on Intel's MCDT list, so it runs under the
            // mitigation (`ic_core::mcdt`). It ends in `vzeroall`, but the
            // compiled Rust around it (the table's conversions, the lane
            // sums' carry) may hold limbs in vector registers, so they are
            // cleared after it (`ic_core::vregs`). `_wipe` is declared
            // first, so dropped last. At most one of this and the AVX2
            // branch runs per call: what this leaves is under 128 bytes.
            let _wipe = ic_core::vregs::Wipe::new();
            let _mcdt = ic_core::mcdt::Guard::enter();
            // SAFETY: `PolyPath::Ifma` is chosen only where `ifma()`
            // confirmed AVX-512F and IFMA; `whole` is a nonzero multiple of
            // 128.
            let d = unsafe { poly_ifma::absorb(&self.acc, &self.r, &self.powers, &data[..whole]) };
            self.acc = reduce(d);
            data = &data[whole..];
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if path != PolyPath::Scalar && data.len() >= POLY_AVX2_MIN && avx2() {
            let whole = data.len() & !63;
            // The kernel multiplies by powers of `r` with `vpmuludq`, which
            // is on Intel's MCDT list, so it runs under the mitigation
            // (`ic_core::mcdt`); and it leaves those powers and the
            // accumulator in vector registers, so they are cleared after it
            // (`ic_core::vregs`). `_wipe` is declared first, so dropped last.
            let _wipe = ic_core::vregs::Wipe::new();
            let _mcdt = ic_core::mcdt::Guard::enter();
            // SAFETY: `avx2()` confirmed AVX2; `whole` is a nonzero multiple
            // of 64.
            let d = unsafe { poly_avx2::absorb(&self.acc, &self.r, &self.powers, &data[..whole]) };
            self.acc = reduce(d);
            data = &data[whole..];
        }
        while data.len() >= 64 {
            self.absorb4(&data[..64]);
            data = &data[64..];
        }
        let mut chunks = data.chunks_exact(16);
        for block in &mut chunks {
            self.absorb_block(block);
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            self.buf[..rest.len()].copy_from_slice(rest);
        }
        self.buffered = rest.len();
    }

    /// Absorb four whole blocks with four independent products.
    ///
    /// Correct for the same reason the one-at-a-time path is; see `powers`.
    fn absorb4(&mut self, blocks: &[u8]) {
        debug_assert_eq!(blocks.len(), 64);
        let mut m = [[0u32; 5]; 4];
        for (i, slot) in m.iter_mut().enumerate() {
            let b = &blocks[i * 16..(i + 1) * 16];
            let t0 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let t1 = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            let t2 = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
            let t3 = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
            // Whole blocks only, so the 2^128 bit is always set.
            *slot = [
                t0 & 0x3ff_ffff,
                ((t0 >> 26) | (t1 << 6)) & 0x3ff_ffff,
                ((t1 >> 20) | (t2 << 12)) & 0x3ff_ffff,
                ((t2 >> 14) | (t3 << 18)) & 0x3ff_ffff,
                (t3 >> 8) | (1 << 24),
            ];
        }

        // The oldest block carries the accumulator and takes the highest power.
        for (limb, a) in m[0].iter_mut().zip(self.acc) {
            *limb += a;
        }

        let multipliers = [self.powers[2], self.powers[1], self.powers[0], self.r];
        let mut d = [0u64; 5];
        for (block, r) in m.iter().zip(multipliers) {
            let part = mul_unreduced(*block, r, five_times(r));
            for (acc, term) in d.iter_mut().zip(part) {
                *acc += term;
            }
        }
        self.acc = reduce(d);
    }
}

/// The shortest input `update` hands to the AVX2 Poly1305: below two groups
/// the lanes' final multiplication by distinct powers costs as much as it
/// saves.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const POLY_AVX2_MIN: usize = 128;

/// The shortest input `update` hands to the IFMA Poly1305, which takes whole
/// 128-byte groups. Below it the AVX2 path is as fast: the IFMA path's
/// `r^5`..`r^8` and its final multiplication are a fixed cost.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const POLY_IFMA_MIN: usize = 256;
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const _: () = assert!(POLY_IFMA_MIN >= 2 * poly_ifma::STRIDE);

/// `[5*r1, 5*r2, 5*r3, 5*r4]`, the companion the reduction folds in.
fn five_times(r: [u32; 5]) -> [u32; 4] {
    [r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5]
}

/// The five limb products, summed but not carried.
///
/// Each term is at most `2^27 * 5*2^26`, and five of them stay under `2^57`,
/// so four of these vectors can be added before carrying without leaving
/// `u64`. That headroom is what lets `absorb4` reduce once instead of四 times.
fn mul_unreduced(h: [u32; 5], r: [u32; 5], s: [u32; 4]) -> [u64; 5] {
    let m = |a: u32, b: u32| a as u64 * b as u64;
    [
        m(h[0], r[0]) + m(h[1], s[3]) + m(h[2], s[2]) + m(h[3], s[1]) + m(h[4], s[0]),
        m(h[0], r[1]) + m(h[1], r[0]) + m(h[2], s[3]) + m(h[3], s[2]) + m(h[4], s[1]),
        m(h[0], r[2]) + m(h[1], r[1]) + m(h[2], r[0]) + m(h[3], s[3]) + m(h[4], s[2]),
        m(h[0], r[3]) + m(h[1], r[2]) + m(h[2], r[1]) + m(h[3], r[0]) + m(h[4], s[3]),
        m(h[0], r[4]) + m(h[1], r[3]) + m(h[2], r[2]) + m(h[3], r[1]) + m(h[4], r[0]),
    ]
}

/// Carry-propagate back into 26-bit limbs, folding `2^130` into `5`.
///
/// The carries are 64-bit, and have to be. One product's limbs are under
/// `2^58` and its carries under `2^32`, which is what this function was
/// first written for. `absorb4` hands it four products summed: limbs up to
/// about `2^60`, a first carry up to about `2^34`, and a last carry whose
/// five-fold is about `2^34` too. Held in a `u32`, the first could be cut
/// short by its cast and the last could overflow its multiplication. That
/// needs the message limbs to be large: for a kilobyte of `0xff` bytes it
/// happened under about one key in twenty, and for random bytes never.
///
/// With 64-bit carries nothing here can wrap: a limb plus a carry is under
/// `2^61`, and `c * 5` under `2^41`.
fn reduce(d: [u64; 5]) -> [u32; 5] {
    const MASK: u64 = 0x3ff_ffff;
    let mut c = d[0] >> 26;
    let a0 = d[0] & MASK;
    let d1 = d[1] + c;
    c = d1 >> 26;
    let a1 = d1 & MASK;
    let d2 = d[2] + c;
    c = d2 >> 26;
    let a2 = d2 & MASK;
    let d3 = d[3] + c;
    c = d3 >> 26;
    let a3 = d3 & MASK;
    let d4 = d[4] + c;
    c = d4 >> 26;
    let a4 = d4 & MASK;
    // 2^130 = 5 mod p, so what carried out of the top comes back in at the
    // bottom five times over.
    let folded = a0 + c * 5;
    let a0 = folded & MASK;
    // Under 2^26 + 2^15: the one limb left a little over its width, as the
    // multiplication expects.
    let a1 = a1 + (folded >> 26);
    [a0 as u32, a1 as u32, a2 as u32, a3 as u32, a4 as u32]
}

impl Mac for Poly1305 {
    type Tag = [u8; 16];
    const TAG_LEN: usize = 16;

    fn new(key: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(
            key.len() == 32,
            InvalidLength,
            "poly1305 key must be 32 bytes"
        );
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);
        // `r` is clamped per RFC 8439 §2.5.
        let r = [
            t0 & 0x3ff_ffff,
            ((t0 >> 26) | (t1 << 6)) & 0x3ff_ff03,
            ((t1 >> 20) | (t2 << 12)) & 0x3ff_c0ff,
            ((t2 >> 14) | (t3 << 18)) & 0x3f0_3fff,
            (t3 >> 8) & 0x000_fffff,
        ];
        let s = [
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        ];
        // r^2, r^3 and r^4, each from the previous by the same multiply the
        // hot path uses. Once per key, off the hot path.
        let rr = five_times(r);
        let mut powers = [[0u32; 5]; 3];
        let mut p = r;
        for slot in powers.iter_mut() {
            p = reduce(mul_unreduced(p, r, rr));
            *slot = p;
        }

        Ok(Self {
            r,
            s,
            powers,
            acc: [0u32; 5],
            buf: [0u8; 16],
            buffered: 0,
        })
    }

    fn update(&mut self, data: &[u8]) {
        self.update_on(data, PolyPath::best());
    }

    fn finalize(mut self) -> [u8; 16] {
        // In a build for an AVX-512 CPU (`-C target-cpu=x86-64-v4`) the
        // compiler vectorises the last block and the final reduction, and
        // leaves accumulator limbs in vector registers; cleared on the way
        // out (`ic_core::vregs`). Once per message.
        let _wipe = ic_core::vregs::Wipe::new();
        if self.buffered > 0 {
            let n = self.buffered;
            let block = self.buf;
            self.absorb_block(&block[..n]);
            self.buffered = 0;
        }

        // Final reduction modulo 2^130 - 5.
        let mut h = self.acc;
        let mut c = h[1] >> 26;
        h[1] &= 0x3ff_ffff;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= 0x3ff_ffff;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= 0x3ff_ffff;
        h[4] += c;
        c = h[4] >> 26;
        h[4] &= 0x3ff_ffff;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= 0x3ff_ffff;
        h[1] += c;

        // g = h + 5, then select g if it did not overflow past 2^130.
        let mut g = [0u32; 5];
        let mut carry = 5u32;
        for i in 0..4 {
            let v = h[i] + carry;
            g[i] = v & 0x3ff_ffff;
            carry = v >> 26;
        }
        // The top limb is left unmasked so the borrow out of 2^130 is visible
        // in its sign bit.
        g[4] = h[4].wrapping_add(carry).wrapping_sub(1 << 26);
        let mask = ((g[4] >> 31) ^ 1).wrapping_neg();
        for i in 0..5 {
            h[i] = (h[i] & !mask) | (g[i] & mask);
        }

        // Serialize as a 128-bit little-endian value, then add `s`.
        let h0 = h[0] | (h[1] << 26);
        let h1 = (h[1] >> 6) | (h[2] << 20);
        let h2 = (h[2] >> 12) | (h[3] << 14);
        let h3 = (h[3] >> 18) | (h[4] << 8);

        let mut f = h0 as u64 + self.s[0] as u64;
        let r0 = f as u32;
        f = h1 as u64 + self.s[1] as u64 + (f >> 32);
        let r1 = f as u32;
        f = h2 as u64 + self.s[2] as u64 + (f >> 32);
        let r2 = f as u32;
        f = h3 as u64 + self.s[3] as u64 + (f >> 32);
        let r3 = f as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&r0.to_le_bytes());
        tag[4..8].copy_from_slice(&r1.to_le_bytes());
        tag[8..12].copy_from_slice(&r2.to_le_bytes());
        tag[12..16].copy_from_slice(&r3.to_le_bytes());
        tag
    }
}

impl SelfTest for Poly1305 {
    fn self_test() -> Result<()> {
        // RFC 8439 §2.5.2.
        let mut key = [0u8; 32];
        ic_core::codec::hex_decode(
            b"85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
            &mut key,
        )?;
        let tag = <Self as Mac>::mac(&key, b"Cryptographic Forum Research Group")?;
        let mut want = [0u8; 16];
        ic_core::codec::hex_decode(b"a8061dc1305136c6c22b8baf0c0127a9", &mut want)?;
        ensure!(ic_core::ct::verify(&want, &tag), SelfTestFailed, "poly1305");
        Ok(())
    }
}

/// RFC 8439 ChaCha20-Poly1305 AEAD.
pub struct ChaCha20Poly1305 {
    key: [u8; 32],
}

impl Drop for ChaCha20Poly1305 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Algorithm for ChaCha20Poly1305 {
    const ID: &'static str = "chacha20-poly1305";
    const NAME: &'static str = "ChaCha20-Poly1305";
}

impl ChaCha20Poly1305 {
    /// Derive the one-time Poly1305 key from block 0 of the ChaCha20 keystream.
    fn poly_key(&self, nonce: &[u8]) -> Result<[u8; 32]> {
        let mut block = [0u8; 64];
        let mut n = [0u8; 12];
        ensure!(nonce.len() == 12, InvalidLength, "chacha20-poly1305 nonce");
        n.copy_from_slice(nonce);
        chacha20_block(&self.key, 0, &n, &mut block);
        let mut k = [0u8; 32];
        k.copy_from_slice(&block[..32]);
        block.zeroize();
        Ok(k)
    }

    /// Compute the AEAD tag over `aad || pad || ciphertext || pad || lengths`.
    ///
    /// Two passes over the message, the keystream and then this, rather than
    /// one pass of cache-sized pieces. Both were measured, at 4 MiB and at
    /// 256 MiB, and the single pass was not distinguishably faster on Zen 5.
    /// What does pay is one pass at the level of instructions, the MAC's
    /// scalar multiplies between the keystream's vector rounds: the AVX2
    /// backend does that (`stitched`), and comes here only for messages
    /// under one group.
    fn tag(&self, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<[u8; 16]> {
        let mut poly_key = self.poly_key(nonce)?;
        // The body of `tag_under`, written out again rather than called: as
        // a call, with the key passed through memory, it cost the bulk path
        // measurably in one of the benchmark's builds.
        #[cfg(target_arch = "x86_64")]
        if aad.len().saturating_add(ciphertext.len()) <= POLY64_MAX {
            let t = poly64::aead_tag(&poly_key, aad, ciphertext);
            poly_key.zeroize();
            return Ok(t);
        }
        let mut m = Poly1305::new(&poly_key)?;
        poly_key.zeroize();

        m.update(aad);
        m.update(&[0u8; 16][..(16 - aad.len() % 16) % 16]);
        m.update(ciphertext);
        m.update(&[0u8; 16][..(16 - ciphertext.len() % 16) % 16]);

        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lens[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
        m.update(&lens);
        Ok(m.finalize())
    }

    /// XOR `src[..dst.len()]` into `dst` in 64-bit words and a byte tail.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline(always)]
    fn xor_slice(dst: &mut [u8], src: &[u8]) {
        debug_assert!(src.len() >= dst.len());
        let len = dst.len();
        let dp = dst.as_mut_ptr();
        let sp = src.as_ptr();
        let mut i = 0usize;
        while i + 8 <= len {
            // SAFETY: `i + 8 <= len <= src.len()`, so both 8-byte unaligned
            // accesses lie inside `dst` and `src`.
            unsafe {
                let a = core::ptr::read_unaligned(dp.add(i).cast::<u64>());
                let b = core::ptr::read_unaligned(sp.add(i).cast::<u64>());
                core::ptr::write_unaligned(dp.add(i).cast::<u64>(), a ^ b);
            }
            i += 8;
        }
        while i < len {
            // SAFETY: `i < len <= src.len()`.
            unsafe { *dp.add(i) ^= *sp.add(i) };
            i += 1;
        }
    }

    /// Seal a message of at most 64 bytes on AVX2 + BMI2 + ADX: compiles the
    /// inlined `poly64` with `mulx`/`adcx`/`adox` and avoids legacy SSE/VEX
    /// transitions. For an exact 64-byte payload, block 1 is XORed directly in
    /// vector registers so only the 32-byte Poly1305 key touches the wiped
    /// stack buffer.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI2 and ADX.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline(never)]
    #[target_feature(enable = "avx2,bmi2,adx")]
    unsafe fn short_seal_pair_bmi2(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<()> {
        debug_assert!(in_out.len() <= 64);
        let _wipe = ic_core::vregs::Wipe::new();
        if let Ok(block) = <&mut [u8; 64]>::try_from(&mut *in_out) {
            let mut pk = Scratch::new(scratch::PolyKeyBuf::zeroed());
            if avx512vl() {
                // SAFETY: `avx512vl()` confirmed AVX-512F and AVX-512VL.
                unsafe { zmm::short_pair_vl::<true>(&self.key, nonce, &mut pk.poly_key, block) };
            } else {
                // SAFETY: AVX2 is enabled on this function.
                unsafe { avx2::short_pair_aead::<true>(&self.key, nonce, &mut pk.poly_key, block) };
            }
            *tag = tag_under(&pk.poly_key, aad, block)?;
            return Ok(());
        }
        let mut buf = Scratch::new(scratch::PairBuf::zeroed());
        let b = &mut *buf;
        if avx512vl() {
            // SAFETY: `avx512vl()` confirmed AVX-512F and AVX-512VL.
            unsafe {
                zmm::short_pair_vl::<false>(&self.key, nonce, &mut b.poly_key, &mut b.stream)
            };
        } else {
            // SAFETY: AVX2 is enabled on this function.
            unsafe {
                avx2::short_pair_aead::<false>(&self.key, nonce, &mut b.poly_key, &mut b.stream)
            };
        }
        Self::xor_slice(in_out, &b.stream);
        *tag = tag_under(&b.poly_key, aad, in_out)?;
        Ok(())
    }

    /// Seal a message of 65..=192 bytes on AVX2 + BMI2 + ADX using blocks
    /// 0..=3 in one call.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI2 and ADX.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline(never)]
    #[target_feature(enable = "avx2,bmi2,adx")]
    unsafe fn short_seal_quad_bmi2(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<()> {
        debug_assert!(in_out.len() > 64 && in_out.len() <= SHORT_MAX);
        let _wipe = ic_core::vregs::Wipe::new();
        if zmm_available() {
            let mut buf = Scratch::new(scratch::QuadBuf::zeroed());
            let b = &mut *buf;
            // SAFETY: `zmm_available()` confirmed AVX-512F.
            unsafe { zmm::short_quad(&self.key, nonce, &mut b.poly_key, &mut b.stream) };
            Self::xor_slice(in_out, &b.stream);
            *tag = tag_under(&b.poly_key, aad, in_out)?;
            return Ok(());
        }
        let mut ks = Scratch::new([0u8; 256]);
        // SAFETY: AVX2 is enabled on this function.
        unsafe { avx2::two_pairs(&self.key, nonce, 0, &mut ks) };
        let (head, stream) = ks.split_at(64);
        let pk: &[u8; 32] = match head.first_chunk::<32>() {
            Some(p) => p,
            None => return Err(ic_core::err!(InvalidLength, "chacha20-poly1305")),
        };
        Self::xor_slice(in_out, stream);
        *tag = tag_under(pk, aad, in_out)?;
        Ok(())
    }

    /// Open a message of at most 64 bytes on AVX2 + BMI2 + ADX: checks the tag
    /// over the ciphertext before the keystream touches `in_out`, and wipes
    /// `in_out` on mismatch.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI2 and ADX.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline(never)]
    #[target_feature(enable = "avx2,bmi2,adx")]
    unsafe fn short_open_pair_bmi2(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<()> {
        debug_assert!(in_out.len() <= 64);
        let _wipe = ic_core::vregs::Wipe::new();
        let mut buf = Scratch::new(scratch::PairBuf::zeroed());
        let b = &mut *buf;
        if avx512vl() {
            // SAFETY: `avx512vl()` confirmed AVX-512F and AVX-512VL.
            unsafe {
                zmm::short_pair_vl::<false>(&self.key, nonce, &mut b.poly_key, &mut b.stream)
            };
        } else {
            // SAFETY: AVX2 is enabled on this function.
            unsafe {
                avx2::short_pair_aead::<false>(&self.key, nonce, &mut b.poly_key, &mut b.stream)
            };
        }
        let expected = tag_under(&b.poly_key, aad, in_out)?;
        if ic_core::ct::verify(&expected, tag) {
            if let Ok(block) = <&mut [u8; 64]>::try_from(&mut *in_out) {
                for (d, k) in block.iter_mut().zip(b.stream.iter()) {
                    *d ^= *k;
                }
            } else {
                Self::xor_slice(in_out, &b.stream);
            }
            Ok(())
        } else {
            in_out.zeroize();
            Err(ic_core::err!(AuthenticationFailed, "chacha20-poly1305"))
        }
    }

    /// Open a message of 65..=192 bytes on AVX2 + BMI2 + ADX using blocks
    /// 0..=3 in one call.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI2 and ADX.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline(never)]
    #[target_feature(enable = "avx2,bmi2,adx")]
    unsafe fn short_open_quad_bmi2(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<()> {
        debug_assert!(in_out.len() > 64 && in_out.len() <= SHORT_MAX);
        let _wipe = ic_core::vregs::Wipe::new();
        if zmm_available() {
            let mut buf = Scratch::new(scratch::QuadBuf::zeroed());
            let b = &mut *buf;
            // SAFETY: `zmm_available()` confirmed AVX-512F.
            unsafe { zmm::short_quad(&self.key, nonce, &mut b.poly_key, &mut b.stream) };
            let expected = tag_under(&b.poly_key, aad, in_out)?;
            if ic_core::ct::verify(&expected, tag) {
                Self::xor_slice(in_out, &b.stream);
                return Ok(());
            }
            in_out.zeroize();
            return Err(ic_core::err!(AuthenticationFailed, "chacha20-poly1305"));
        }
        let mut ks = Scratch::new([0u8; 256]);
        // SAFETY: AVX2 is enabled on this function.
        unsafe { avx2::two_pairs(&self.key, nonce, 0, &mut ks) };
        let (head, stream) = ks.split_at(64);
        let pk: &[u8; 32] = match head.first_chunk::<32>() {
            Some(p) => p,
            None => return Err(ic_core::err!(InvalidLength, "chacha20-poly1305")),
        };
        let expected = tag_under(pk, aad, in_out)?;
        if ic_core::ct::verify(&expected, tag) {
            Self::xor_slice(in_out, stream);
            Ok(())
        } else {
            in_out.zeroize();
            Err(ic_core::err!(AuthenticationFailed, "chacha20-poly1305"))
        }
    }

    /// Fallback short seal for AVX2 CPUs without BMI2/ADX (e.g. Haswell).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[cold]
    #[inline(never)]
    unsafe fn short_seal_avx2(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<()> {
        debug_assert!(in_out.len() <= SHORT_MAX);
        let _wipe = ic_core::vregs::Wipe::new();
        let pairs = if in_out.len() <= 64 {
            avx2::Pairs::One
        } else {
            avx2::Pairs::Two
        };
        let mut ks = Scratch::new([0u8; 256]);
        // SAFETY: AVX2, as the caller guarantees.
        unsafe { avx2::short_blocks(&self.key, nonce, 0, pairs, &mut ks) };
        let (head, stream) = ks.split_at(64);
        let pk: &[u8; 32] = match head.first_chunk::<32>() {
            Some(p) => p,
            None => return Err(ic_core::err!(InvalidLength, "chacha20-poly1305")),
        };
        Self::xor_slice(in_out, stream);
        *tag = tag_under(pk, aad, in_out)?;
        Ok(())
    }

    /// Fallback short open for AVX2 CPUs without BMI2/ADX.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[cold]
    #[inline(never)]
    unsafe fn short_open_avx2(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<()> {
        debug_assert!(in_out.len() <= SHORT_MAX);
        let _wipe = ic_core::vregs::Wipe::new();
        let pairs = if in_out.len() <= 64 {
            avx2::Pairs::One
        } else {
            avx2::Pairs::Two
        };
        let mut ks = Scratch::new([0u8; 256]);
        // SAFETY: AVX2, as the caller guarantees.
        unsafe { avx2::short_blocks(&self.key, nonce, 0, pairs, &mut ks) };
        let (head, stream) = ks.split_at(64);
        let pk: &[u8; 32] = match head.first_chunk::<32>() {
            Some(p) => p,
            None => return Err(ic_core::err!(InvalidLength, "chacha20-poly1305")),
        };
        let expected = tag_under(pk, aad, in_out)?;
        if ic_core::ct::verify(&expected, tag) {
            Self::xor_slice(in_out, stream);
            Ok(())
        } else {
            in_out.zeroize();
            Err(ic_core::err!(AuthenticationFailed, "chacha20-poly1305"))
        }
    }
}

impl ChaCha20Poly1305 {
    /// Seal or open a message that is not a whole number of kilobytes on the
    /// AVX-512 backend: the Poly1305 key (block 0) and the message's last
    /// blocks -- what is left after its whole sixteen-block groups -- in one
    /// group of the sixteen-block kernel, its lanes at those counters; the
    /// whole groups as usual. Otherwise the key would be one block by the
    /// one-block function and the last blocks a group or AVX2 kernel of their
    /// own: about the cost of a group each. Past 960 bytes the last blocks
    /// are sixteen and one lane is short; that one is the one-block
    /// function's.
    ///
    /// Opening checks the tag over the ciphertext before the keystream
    /// touches it, as the other paths do.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline(never)]
    unsafe fn scattered(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8; 16],
        seal: bool,
    ) -> Result<()> {
        let len = in_out.len();
        // As `xor_keystream` refuses: the message's blocks from counter 1
        // must not run past the last counter.
        ensure!(
            (len as u64).div_ceil(64) < 1 << 32,
            CounterExhausted,
            "chacha20 block counter"
        );
        // The sixteen-block group ends in `vzeroall`, but the XOR of its
        // keystream into the message is compiled Rust, which the compiler
        // vectorises; cleared on every way out (`ic_core::vregs`). No
        // listed multiply runs here, so no MCDT guard; Poly1305 takes its
        // own in `update`.
        let _wipe = ic_core::vregs::Wipe::new();
        let whole = len / zmm::STRIDE * zmm::STRIDE;
        let rest = len - whole;
        // The counter of the first block after the whole groups.
        let base = 1u32.wrapping_add((whole / 64) as u32);
        let mut lanes = zmm::LaneOffsets([0; 16]);
        for (i, lane) in lanes.0.iter_mut().enumerate().skip(1) {
            *lane = base.wrapping_add(i as u32 - 1);
        }
        let mut start = zmm::Start::zeroed();
        start.fill(&self.key, nonce, 0);
        let mut ks = Scratch::new([0u8; zmm::STRIDE]);
        // SAFETY: AVX-512F, as the caller guarantees; `ks` is one group.
        unsafe { zmm::scattered(&start, &lanes, &mut ks) };
        let mut poly_key = Scratch::new([0u8; 32]);
        poly_key.copy_from_slice(&ks[..32]);

        let apply = |buf: &mut [u8]| {
            let (body, tail) = buf.split_at_mut(whole);
            if whole > 0 {
                // SAFETY: AVX-512F, as the caller guarantees; `body` is a
                // nonzero whole number of groups.
                unsafe { zmm::groups(&start, 1, body) };
            }
            let (near, far) = tail.split_at_mut(rest.min(zmm::STRIDE - 64));
            for (d, k) in near.iter_mut().zip(&ks[64..]) {
                *d ^= k;
            }
            if !far.is_empty() {
                let mut block = Scratch::new([0u8; 64]);
                chacha20_block(&self.key, base.wrapping_add(15), nonce, &mut block);
                for (d, k) in far.iter_mut().zip(block.iter()) {
                    *d ^= k;
                }
            }
        };
        if seal {
            apply(in_out);
            *tag = tag_under(&poly_key, aad, in_out)?;
            return Ok(());
        }
        let expected = tag_under(&poly_key, aad, in_out)?;
        if !ic_core::ct::verify(&expected, tag) {
            in_out.zeroize();
            return Err(ic_core::err!(AuthenticationFailed, "chacha20-poly1305"));
        }
        apply(in_out);
        // `ks`, `poly_key` and `start` are wiped as they drop.
        Ok(())
    }
}

impl ChaCha20Poly1305 {
    /// Seal or open on AVX2 in one pass: Poly1305 in radix 2^64 stitched into
    /// the eight-block kernel's rounds (`avx2::eight_blocks_mac`), so that the
    /// scalar multiplier works while the vector units run the rounds, rather
    /// than the keystream and the MAC each walking the message in turn.
    ///
    /// Sealing MACs each group of ciphertext while the next group's keystream
    /// is computed: the first group is the plain kernel's, and the last whole
    /// group is MACed while a tail of more than one block has its keystream
    /// computed as one more group, or after the loop otherwise. Opening MACs each
    /// group in the same call that decrypts it, the MAC's reads coming before
    /// the keystream is XORed in, and the tail after the loop; the tag is
    /// checked before the tail is decrypted, and on a mismatch the whole
    /// buffer is wiped, as the other paths leave it. No plaintext is returned
    /// unless the tag matches.
    ///
    /// The compiler spills words of the one-time Poly1305 key (`r1`,
    /// `r1 + r1/4`, `s1`) to slots of this path's frames, which the wiped
    /// state's `Drop` does not reach, so the dead frames below are
    /// overwritten on return (`ic_core::stack_scrub`, [`STITCH_SCRUB`]).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline(never)]
    unsafe fn stitched(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8; 16],
        seal: bool,
    ) -> Result<()> {
        // SAFETY: the caller guarantees AVX2.
        let outcome = unsafe { self.stitched_unscrubbed(nonce, aad, in_out, tag, seal) };
        ic_core::stack_scrub::<STITCH_SCRUB>();
        outcome
    }

    /// [`Self::stitched`] before its scrub: every frame that holds the key
    /// lies below the caller's stack pointer, where the scrub reaches.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline(never)]
    unsafe fn stitched_unscrubbed(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8; 16],
        seal: bool,
    ) -> Result<()> {
        let len = in_out.len();
        // As `xor_keystream` refuses, before anything is touched: the
        // message's blocks from counter 1 must not run past the last counter.
        // The dispatch sends such a message to the two-pass path instead
        // (`fits_the_counter`), which opens it in the old order -- the tag
        // checked first -- so this is a backstop.
        ensure!(
            fits_the_counter(len),
            CounterExhausted,
            "chacha20 block counter"
        );
        // The kernels leave keystream and key-derived rows in the vector
        // registers; cleared on every way out (`ic_core::vregs`). The
        // radix-2^64 Poly1305 is `MUL` on general registers, not on Intel's
        // MCDT list, as on the short path.
        let _wipe = ic_core::vregs::Wipe::new();
        // The one-time Poly1305 key, block 0, made where it is kept and
        // wiped there ("Keyed in place", docs/CONSTANT_TIME.md): returned
        // by value from `poly_key`, it was copied through the frame and the
        // copy left behind.
        let mut st = {
            let mut block = Scratch::new([0u8; 64]);
            chacha20_block(&self.key, 0, nonce, &mut block);
            let mut poly_key = Scratch::new([0u8; 32]);
            poly_key.copy_from_slice(&block[..32]);
            poly64::State::new(&poly_key)
        };
        st.padded(aad);

        let groups = len / avx2::STRIDE;
        let whole = groups * avx2::STRIDE;
        let base = in_out.as_mut_ptr();
        // The keystream's scratch, wiped once when the message is done.
        let mut words = Scratch::new(avx2::Words::new());
        let mut counter = 1u32;
        for g in 0..groups {
            // SAFETY: `g < groups`, so the group is inside `in_out`.
            let data = unsafe { base.add(g * avx2::STRIDE) };
            if seal && g == 0 {
                // SAFETY: AVX2, as the caller guarantees; the group is
                // STRIDE bytes of `in_out`, borrowed by nothing else here.
                let group = unsafe { &mut *data.cast::<[u8; avx2::STRIDE]>() };
                // SAFETY: as above.
                unsafe { avx2::eight_blocks(&self.key, nonce, counter, group, &mut words) };
            } else {
                // Sealing MACs the group before, already ciphertext; opening
                // MACs this one, still ciphertext.
                let mac = if seal {
                    // SAFETY: `g >= 1`, so the group before is inside `in_out`.
                    unsafe { data.sub(avx2::STRIDE) }
                } else {
                    data
                };
                // SAFETY: AVX2, as the caller guarantees; `data` and `mac` are
                // each STRIDE bytes of `in_out`, which no reference borrows
                // while the kernel runs.
                unsafe {
                    avx2::eight_blocks_mac(
                        &self.key, nonce, counter, data, mac, &mut words, &mut st,
                    )
                };
            }
            counter = counter.wrapping_add(avx2::LANES as u32);
        }

        if seal {
            let tail = len - whole;
            // A tail over one block: its keystream as one more group, into a
            // wiped scratch buffer, while the last whole group is MACed.
            // Measured against the tail's own kernels and the MAC after them:
            // faster from 128 bytes of tail, at parity at 16 and 64.
            if groups > 0 && tail > 64 {
                // The blocks past the message are computed and not used; their
                // counters may wrap, which is harmless because the check
                // above has bounded every block that is used.
                let mut ks = Scratch::new([0u8; avx2::STRIDE]);
                // SAFETY: AVX2, as the caller guarantees; `ks` is STRIDE bytes
                // of its own, and the last whole group STRIDE bytes of
                // `in_out`, which no reference borrows while the kernel runs.
                unsafe {
                    avx2::eight_blocks_mac(
                        &self.key,
                        nonce,
                        counter,
                        ks.as_mut_ptr(),
                        base.add(whole - avx2::STRIDE),
                        &mut words,
                        &mut st,
                    )
                };
                for (d, k) in in_out[whole..].iter_mut().zip(ks.iter()) {
                    *d ^= k;
                }
                st.padded(&in_out[whole..]);
            } else {
                xor_keystream(
                    Backend::Avx2,
                    &self.key,
                    nonce,
                    counter,
                    &mut in_out[whole..],
                )?;
                // The last group, which the loop sealed but did not MAC, and
                // the tail, if either.
                st.padded(&in_out[whole.saturating_sub(avx2::STRIDE)..]);
            }
            st.block(aad.len() as u64, len as u64);
            *tag = st.finish();
            return Ok(());
        }
        st.padded(&in_out[whole..]);
        st.block(aad.len() as u64, len as u64);
        if !ic_core::ct::verify(&st.finish(), tag) {
            in_out.zeroize();
            return Err(ic_core::err!(AuthenticationFailed, "chacha20-poly1305"));
        }
        xor_keystream(
            Backend::Avx2,
            &self.key,
            nonce,
            counter,
            &mut in_out[whole..],
        )
        // `words` and `st` are wiped as they drop.
    }
}

/// The shortest message [`ChaCha20Poly1305`] seals and opens by its stitched
/// AVX2 path, which needs a whole eight-block group.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const STITCH_MIN: usize = 512;

/// Bytes of stack below [`ChaCha20Poly1305::stitched`] scrubbed on return.
/// With the scrub undone, the dead-stack test
/// (`the_stitched_path_leaves_no_poly1305_key_in_dead_stack`) found the
/// deepest word of the Poly1305 key about 1.5 KiB below its frame, in the
/// default, `x86-64-v3` and `x86-64-v4` builds, and a 1 KiB scrub left it;
/// 4 KiB is that with margin, one `rep stosb`.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const STITCH_SCRUB: usize = 4096;

/// Whether a message of `len` bytes, from block counter 1, stays within the
/// 32-bit counter (RFC 8439's `P_MAX`, about 256 GiB).
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn fits_the_counter(len: usize) -> bool {
    (len as u64).div_ceil(64) < 1 << 32
}

/// The longest message [`ChaCha20Poly1305`] seals and opens by its short
/// path: three blocks, so that with the Poly1305 key's block it is one call
/// of the two-block kernel on two pairs.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const SHORT_MAX: usize = 192;

/// The longest associated data and ciphertext, together, whose tag is
/// computed in radix 2^64 ([`poly64`]) rather than by [`Poly1305`], whose
/// AVX2 path is the faster from about here.
#[cfg(target_arch = "x86_64")]
const POLY64_MAX: usize = 256;

/// The AEAD tag (RFC 8439 section 2.8) under the one-time key `poly_key`:
/// Poly1305 over `aad`, padding, `ciphertext`, padding and the two lengths.
/// For the short path, whose key comes out of the same kernel call as its
/// keystream.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[inline(always)]
fn tag_under(poly_key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> Result<[u8; 16]> {
    if aad.len().saturating_add(ciphertext.len()) <= POLY64_MAX {
        return Ok(poly64::aead_tag(poly_key, aad, ciphertext));
    }
    tag_under_long(poly_key, aad, ciphertext)
}

#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[cold]
#[inline(never)]
fn tag_under_long(poly_key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> Result<[u8; 16]> {
    let mut m = Poly1305::new(poly_key)?;
    m.update(aad);
    m.update(&[0u8; 16][..(16 - aad.len() % 16) % 16]);
    m.update(ciphertext);
    m.update(&[0u8; 16][..(16 - ciphertext.len() % 16) % 16]);

    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    m.update(&lens);
    Ok(m.finalize())
}

impl Aead for ChaCha20Poly1305 {
    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;

    fn new(key: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(key.len() == 32, InvalidLength, "chacha20-poly1305 key");
        let mut k = [0u8; 32];
        k.copy_from_slice(key);
        Ok(Self { key: k })
    }

    /// The key copied straight into `slot`: `new` copies it into a local
    /// and returns it by value, and those copies are left in dead frames
    /// (docs/CONSTANT_TIME.md, "Keyed in place").
    fn new_in<'a>(slot: &'a mut Option<Self>, key: &[u8]) -> Result<&'a mut Self> {
        ic_core::module::operational()?;
        ensure!(key.len() == 32, InvalidLength, "chacha20-poly1305 key");
        let me = slot.insert(Self { key: [0u8; 32] });
        me.key.copy_from_slice(key);
        Ok(me)
    }

    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(
            tag.len() == 16,
            InvalidLength,
            "chacha20-poly1305 tag buffer"
        );
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if in_out.len() <= SHORT_MAX && avx2() {
            let n: &[u8; 12] = nonce
                .try_into()
                .map_err(|_| ic_core::err!(InvalidLength, "chacha20-poly1305 nonce"))?;
            let t: &mut [u8; 16] = tag
                .try_into()
                .map_err(|_| ic_core::err!(InvalidLength, "chacha20-poly1305 tag buffer"))?;
            if avx2_bmi2_adx() {
                if in_out.len() <= 64 {
                    // SAFETY: `avx2_bmi2_adx()` confirmed AVX2, BMI2 and ADX.
                    return unsafe { self.short_seal_pair_bmi2(n, aad, in_out, t) };
                }
                // SAFETY: `avx2_bmi2_adx()` confirmed AVX2, BMI2 and ADX.
                return unsafe { self.short_seal_quad_bmi2(n, aad, in_out, t) };
            }
            // SAFETY: `avx2()` confirmed AVX2.
            return unsafe { self.short_seal_avx2(n, aad, in_out, t) };
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if !in_out.len().is_multiple_of(zmm::STRIDE) && best_backend() == Backend::Zmm {
            let n: &[u8; 12] = nonce
                .try_into()
                .map_err(|_| ic_core::err!(InvalidLength, "chacha20-poly1305 nonce"))?;
            let mut t = [0u8; 16];
            // SAFETY: `Backend::Zmm` is chosen only where `zmm_available()`
            // confirmed AVX-512F.
            unsafe { self.scattered(n, aad, in_out, &mut t, true)? };
            tag.copy_from_slice(&t);
            return Ok(());
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if in_out.len() >= STITCH_MIN
            && fits_the_counter(in_out.len())
            && best_backend() == Backend::Avx2
        {
            let n: &[u8; 12] = nonce
                .try_into()
                .map_err(|_| ic_core::err!(InvalidLength, "chacha20-poly1305 nonce"))?;
            let mut t = [0u8; 16];
            // SAFETY: `Backend::Avx2` is chosen only where `avx2()` confirmed
            // AVX2.
            unsafe { self.stitched(n, aad, in_out, &mut t, true)? };
            tag.copy_from_slice(&t);
            return Ok(());
        }
        // Block 0 is reserved for the Poly1305 key, so data starts at block 1.
        chacha20_xor(&self.key, nonce, 1, in_out)?;
        let t = self.tag(nonce, aad, in_out)?;
        tag.copy_from_slice(&t);
        Ok(())
    }

    fn open_detached(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(tag.len() == 16, InvalidLength, "chacha20-poly1305 tag");
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if in_out.len() <= SHORT_MAX && avx2() {
            let n: &[u8; 12] = nonce
                .try_into()
                .map_err(|_| ic_core::err!(InvalidLength, "chacha20-poly1305 nonce"))?;
            let t: &[u8; 16] = tag
                .try_into()
                .map_err(|_| ic_core::err!(InvalidLength, "chacha20-poly1305 tag"))?;
            if avx2_bmi2_adx() {
                if in_out.len() <= 64 {
                    // SAFETY: `avx2_bmi2_adx()` confirmed AVX2, BMI2 and ADX.
                    return unsafe { self.short_open_pair_bmi2(n, aad, in_out, t) };
                }
                // SAFETY: `avx2_bmi2_adx()` confirmed AVX2, BMI2 and ADX.
                return unsafe { self.short_open_quad_bmi2(n, aad, in_out, t) };
            }
            // SAFETY: `avx2()` confirmed AVX2.
            return unsafe { self.short_open_avx2(n, aad, in_out, t) };
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if !in_out.len().is_multiple_of(zmm::STRIDE) && best_backend() == Backend::Zmm {
            let n: &[u8; 12] = nonce
                .try_into()
                .map_err(|_| ic_core::err!(InvalidLength, "chacha20-poly1305 nonce"))?;
            let mut t = [0u8; 16];
            t.copy_from_slice(tag);
            // SAFETY: `Backend::Zmm` is chosen only where `zmm_available()`
            // confirmed AVX-512F.
            return unsafe { self.scattered(n, aad, in_out, &mut t, false) };
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if in_out.len() >= STITCH_MIN
            && fits_the_counter(in_out.len())
            && best_backend() == Backend::Avx2
        {
            let n: &[u8; 12] = nonce
                .try_into()
                .map_err(|_| ic_core::err!(InvalidLength, "chacha20-poly1305 nonce"))?;
            let mut t = [0u8; 16];
            t.copy_from_slice(tag);
            // SAFETY: `Backend::Avx2` is chosen only where `avx2()` confirmed
            // AVX2.
            return unsafe { self.stitched(n, aad, in_out, &mut t, false) };
        }
        let expected = self.tag(nonce, aad, in_out)?;
        if !ic_core::ct::verify(&expected, tag) {
            in_out.zeroize();
            return Err(ic_core::err!(AuthenticationFailed, "chacha20-poly1305"));
        }
        chacha20_xor(&self.key, nonce, 1, in_out)
    }
}

impl SelfTest for ChaCha20Poly1305 {
    fn self_test() -> Result<()> {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        let c = <Self as Aead>::new(&key)?;
        let mut buf = *b"self-test payload";
        let original = buf;
        let mut tag = [0u8; 16];
        c.seal_detached(&nonce, b"aad", &mut buf, &mut tag)?;
        ensure!(buf != original, SelfTestFailed, "chacha20-poly1305");
        c.open_detached(&nonce, b"aad", &mut buf, &tag)?;
        ensure!(buf == original, SelfTestFailed, "chacha20-poly1305");
        Ok(())
    }
}

/// XChaCha20-Poly1305: ChaCha20-Poly1305 with a 192-bit nonce
/// (draft-irtf-cfrg-xchacha-03).
///
/// The first 16 bytes of the nonce and the key give a subkey through
/// HChaCha20; the last 8, after four zero bytes, are the nonce
/// ChaCha20-Poly1305 runs with under that subkey.
///
/// The point is the nonce's length. A 96-bit nonce drawn at random collides
/// often enough that a long-lived key cannot use one; a 192-bit one does not,
/// so [`seal_with_random_nonce`](Self::seal_with_random_nonce) draws each
/// nonce and needs no counter kept anywhere. That is what to use. Passing a
/// nonce by hand through [`Aead`] is for a protocol that dictates one, and
/// carries the same rule as every AEAD: never twice under one key.
///
/// The specification is an Internet-Draft that expired in 2020 without
/// becoming an RFC. The construction is what libsodium, Go and Tink implement,
/// and it is checked here against the draft's vectors and Project
/// Wycheproof's.
pub struct XChaCha20Poly1305 {
    key: [u8; 32],
}

impl Drop for XChaCha20Poly1305 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Algorithm for XChaCha20Poly1305 {
    const ID: &'static str = "xchacha20-poly1305";
    const NAME: &'static str = "XChaCha20-Poly1305";
}

impl XChaCha20Poly1305 {
    /// The ChaCha20-Poly1305 instance and 96-bit nonce a 192-bit nonce names.
    ///
    /// The subkey lives only inside the returned cipher, which wipes it when
    /// dropped.
    fn inner(&self, nonce: &[u8]) -> Result<(ChaCha20Poly1305, [u8; 12])> {
        ensure!(
            nonce.len() == 24,
            InvalidLength,
            "xchacha20-poly1305 nonce must be 24 bytes"
        );
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&nonce[..16]);
        let inner = ChaCha20Poly1305 {
            key: hchacha20(&self.key, &prefix),
        };
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&nonce[16..]);
        Ok((inner, n))
    }

    /// Seal under a nonce drawn from `rng`, and return the nonce.
    ///
    /// The nonce is not secret; send it with the ciphertext. Pass
    /// `ic_drbg::Rng`, not raw OS bytes.
    pub fn seal_with_random_nonce<R: RandomSource + ?Sized>(
        &self,
        rng: &mut R,
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<[u8; 24]> {
        ic_core::module::operational()?;
        ensure!(
            tag.len() == 16,
            InvalidLength,
            "xchacha20-poly1305 tag buffer"
        );
        let mut nonce = [0u8; 24];
        rng.fill(&mut nonce)?;
        self.seal_detached(&nonce, aad, in_out, tag)?;
        Ok(nonce)
    }
}

impl Aead for XChaCha20Poly1305 {
    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 24;
    const TAG_LEN: usize = 16;

    fn new(key: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(key.len() == 32, InvalidLength, "xchacha20-poly1305 key");
        let mut k = [0u8; 32];
        k.copy_from_slice(key);
        Ok(Self { key: k })
    }

    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()> {
        ic_core::module::operational()?;
        let (inner, n) = self.inner(nonce)?;
        inner.seal_detached(&n, aad, in_out, tag)
    }

    fn open_detached(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<()> {
        ic_core::module::operational()?;
        let (inner, n) = self.inner(nonce)?;
        inner.open_detached(&n, aad, in_out, tag)
    }
}

impl SelfTest for XChaCha20Poly1305 {
    /// The AEAD vector of draft-irtf-cfrg-xchacha-03 appendix A.3.1, sealed
    /// and opened.
    fn self_test() -> Result<()> {
        let mut key = [0u8; 32];
        for (i, k) in key.iter_mut().enumerate() {
            *k = 0x80 + i as u8;
        }
        let mut nonce = [0u8; 24];
        for (i, n) in nonce.iter_mut().enumerate() {
            *n = 0x40 + i as u8;
        }
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext: &[u8; 114] = b"Ladies and Gentlemen of the class of '99: If I could offer \
you only one tip for the future, sunscreen would be it.";
        let mut want = [0u8; 114];
        ic_core::codec::hex_decode(
            b"bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
              731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
              2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
              21f9664c97637da9768812f615c68b13b52e",
            &mut want,
        )?;
        let mut want_tag = [0u8; 16];
        ic_core::codec::hex_decode(b"c0875924c1c7987947deafd8780acf49", &mut want_tag)?;

        let c = <Self as Aead>::new(&key)?;
        let mut buf = *plaintext;
        let mut tag = [0u8; 16];
        c.seal_detached(&nonce, &aad, &mut buf, &mut tag)?;
        ensure!(buf == want, SelfTestFailed, "xchacha20-poly1305");
        ensure!(
            ic_core::ct::verify(&want_tag, &tag),
            SelfTestFailed,
            "xchacha20-poly1305"
        );
        c.open_detached(&nonce, &aad, &mut buf, &tag)?;
        ensure!(&buf == plaintext, SelfTestFailed, "xchacha20-poly1305");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a closure run by `residue_after` leaves in the vector registers,
    /// apart from the output bytes it reports.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    fn stray_after(
        run: extern "sysv64" fn(*mut ()),
    ) -> Option<std::vec::Vec<ic_core::vregs::Stray>> {
        let regs = ic_core::vregs::residue_after(run, core::ptr::null_mut())?;
        let out = OUT.with(|o| *o.borrow());
        Some(ic_core::vregs::stray_words(&regs, &[&out]))
    }

    // The probed functions copy their outputs here, into a fixed array, so
    // that no vector's pointer or length passes through a vector register.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    std::thread_local! {
        static OUT: core::cell::RefCell<[u8; 4096]> = const { core::cell::RefCell::new([0; 4096]) };
    }

    /// The vector keystreams, both vector Poly1305s and every AEAD path
    /// leave nothing in the vector registers but their outputs
    /// (`ic_core::vregs`), read by one asm block straight after each
    /// returns. Lengths: 1000 bytes takes the widest keystream, its tail and
    /// the fastest Poly1305 (on an AVX-512 CPU, the AEAD's scattered group
    /// and the IFMA Poly1305); 100 takes the AEAD's short path; 2048, whole
    /// sixteen-block groups. The AVX2 and IFMA Poly1305s are also run by
    /// name, so a CPU with IFMA still checks the AVX2 one.
    ///
    /// Each vector Poly1305 runs under Intel's MCDT mitigation, counted in
    /// debug builds: exactly one guard per `update` that reaches a vector
    /// kernel, none for one that does not, and one per AEAD message but on
    /// the AVX2 backend's stitched path, whose Poly1305 is scalar.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_vector_paths_leave_no_vector_residue() {
        if !avx2() {
            println!("no AVX2; the vector paths were not exercised");
            return;
        }
        extern "sysv64" fn keystream(_: *mut ()) {
            let mut data = [0x5au8; 1000];
            chacha20_xor(&[7u8; 32], &[3u8; 12], 1, &mut data).unwrap();
            OUT.with(|o| o.borrow_mut()[..1000].copy_from_slice(&data));
        }
        extern "sysv64" fn poly(_: *mut ()) {
            let mut m = <Poly1305 as Mac>::new(&[9u8; 32]).unwrap();
            m.update(&[0x5au8; 1000]);
            let tag = m.finalize();
            OUT.with(|o| o.borrow_mut()[..16].copy_from_slice(&tag));
        }
        fn seal(len: usize) {
            let c = ChaCha20Poly1305::new(&[7u8; 32]).unwrap();
            let mut data = [0x5au8; 1000];
            let mut tag = [0u8; 16];
            c.seal_detached(&[3u8; 12], b"aad", &mut data[..len], &mut tag)
                .unwrap();
            OUT.with(|o| {
                let mut o = o.borrow_mut();
                o[..len].copy_from_slice(&data[..len]);
                o[len..len + 16].copy_from_slice(&tag);
            });
        }
        extern "sysv64" fn seal_long(_: *mut ()) {
            seal(1000)
        }
        extern "sysv64" fn seal_short(_: *mut ()) {
            seal(100)
        }
        extern "sysv64" fn seal_groups(_: *mut ()) {
            let c = ChaCha20Poly1305::new(&[7u8; 32]).unwrap();
            let mut data = [0x5au8; 2048];
            let mut tag = [0u8; 16];
            c.seal_detached(&[3u8; 12], b"aad", &mut data, &mut tag)
                .unwrap();
            OUT.with(|o| {
                let mut o = o.borrow_mut();
                o[..2048].copy_from_slice(&data);
                o[2048..2064].copy_from_slice(&tag);
            });
        }
        // The stitched AVX2 path, called directly, so that a CPU whose
        // dispatch takes the AVX-512 path still runs it: a tail over one
        // block, sealed by one more stitched group.
        fn stitched(open: bool) {
            let c = ChaCha20Poly1305::new(&[7u8; 32]).unwrap();
            let mut data = [0x5au8; 1000];
            let mut tag = [0u8; 16];
            // SAFETY: the test returns early without AVX2.
            unsafe { c.stitched(&[3u8; 12], b"aad", &mut data, &mut tag, true) }.unwrap();
            let ct = data;
            if open {
                // SAFETY: as above.
                unsafe { c.stitched(&[3u8; 12], b"aad", &mut data, &mut tag, false) }.unwrap();
            }
            OUT.with(|o| {
                let mut o = o.borrow_mut();
                o[..1000].copy_from_slice(&data);
                o[1000..2000].copy_from_slice(&ct);
                o[2000..2016].copy_from_slice(&tag);
            });
        }
        extern "sysv64" fn stitched_seal(_: *mut ()) {
            stitched(false)
        }
        extern "sysv64" fn stitched_open(_: *mut ()) {
            stitched(true)
        }
        // Sealing ends in Poly1305's `finalize`, whose clear would hide what
        // the keystream left; opening ends in the keystream.
        extern "sysv64" fn open_long(_: *mut ()) {
            let c = ChaCha20Poly1305::new(&[7u8; 32]).unwrap();
            let mut data = [0x5au8; 1000];
            let mut tag = [0u8; 16];
            c.seal_detached(&[3u8; 12], b"aad", &mut data, &mut tag)
                .unwrap();
            let ct = data;
            c.open_detached(&[3u8; 12], b"aad", &mut data, &tag)
                .unwrap();
            OUT.with(|o| {
                let mut o = o.borrow_mut();
                o[..1000].copy_from_slice(&data);
                o[1000..2000].copy_from_slice(&ct);
                o[2000..2016].copy_from_slice(&tag);
            });
        }
        fn poly_on(path: PolyPath) {
            let mut m = Poly1305::new(&[9u8; 32]).unwrap();
            m.update_on(&[0x5au8; 1000], path);
            let tag = m.finalize();
            OUT.with(|o| o.borrow_mut()[..16].copy_from_slice(&tag));
        }
        extern "sysv64" fn poly_avx2(_: *mut ()) {
            poly_on(PolyPath::Avx2)
        }
        extern "sysv64" fn poly_ifma(_: *mut ()) {
            poly_on(PolyPath::Ifma)
        }
        // `update` alone, read before `finalize`'s own clear could hide
        // what the kernel's wrapper left. The `Poly1305` is built outside
        // the window and passed in, because in an `x86-64-v4` build the
        // compiler vectorises the key's powers in `new` and leaves them in
        // registers until `finalize` clears them. Its output is its state,
        // in memory, so nothing is allowed in a register. 1024 bytes, which
        // either kernel takes whole, for the same reason: the portable tail
        // code is vectorised too.
        fn update_on(m: *mut (), path: PolyPath) {
            // SAFETY: `update_runs` passes a live, exclusive `Poly1305`.
            let m = unsafe { &mut *(m as *mut Poly1305) };
            m.update_on(&[0x5au8; 1024], path);
            OUT.with(|o| o.borrow_mut().fill(0));
        }
        extern "sysv64" fn update_avx2(m: *mut ()) {
            update_on(m, PolyPath::Avx2)
        }
        extern "sysv64" fn update_ifma(m: *mut ()) {
            update_on(m, PolyPath::Ifma)
        }
        // Every path is read before the test fails, so that a failure lists
        // all of them.
        let mut left = std::vec::Vec::new();
        let mut runs = std::vec![
            ("keystream", keystream as extern "sysv64" fn(*mut ())),
            ("poly1305", poly),
            ("poly1305 avx2", poly_avx2),
            ("seal 1000", seal_long),
            ("seal 100", seal_short),
            ("seal 2048", seal_groups),
            ("open 1000", open_long),
            ("stitched seal 1000", stitched_seal),
            ("stitched open 1000", stitched_open),
        ];
        if ifma() {
            runs.push(("poly1305 ifma", poly_ifma));
        } else {
            println!("no IFMA; the IFMA Poly1305 was not exercised");
        }
        for (name, run) in runs {
            let Some(stray) = stray_after(run) else {
                return;
            };
            if !stray.is_empty() {
                left.push(std::format!("{name} left in vector registers: {stray:x?}"));
            }
        }
        let mut update_runs = std::vec![(
            "poly1305 avx2, update",
            update_avx2 as extern "sysv64" fn(*mut ())
        )];
        if ifma() {
            update_runs.push(("poly1305 ifma, update", update_ifma));
        }
        for (name, run) in update_runs {
            let mut m = Poly1305::new(&[9u8; 32]).unwrap();
            let Some(regs) = ic_core::vregs::residue_after(run, (&mut m as *mut Poly1305).cast())
            else {
                return;
            };
            let stray = ic_core::vregs::stray_words(&regs, &[]);
            if !stray.is_empty() {
                left.push(std::format!("{name} left in vector registers: {stray:x?}"));
            }
        }
        assert!(
            left.is_empty(),
            "{}",
            left.join(
                "
"
            )
        );
        // The AVX2 Poly1305 multiplies with `vpmuludq` and the IFMA one with
        // `vpmadd52luq`/`vpmadd52huq`, all on Intel's MCDT list, so each
        // takes the mitigation, counted in debug builds.
        if cfg!(debug_assertions) {
            let guards = |f: &dyn Fn()| {
                let before = ic_core::mcdt::taken();
                f();
                ic_core::mcdt::taken() - before
            };
            let mac = |len: usize, path: PolyPath| {
                let mut m = Poly1305::new(&[9u8; 32]).unwrap();
                m.update_on(&[0x5au8; 3000][..len], path);
                let _ = m.finalize();
            };
            let seal = |len: usize| {
                let c = ChaCha20Poly1305::new(&[7u8; 32]).unwrap();
                let mut data = [0x5au8; 3000];
                let mut tag = [0u8; 16];
                c.seal_detached(&[3u8; 12], b"aad", &mut data[..len], &mut tag)
                    .unwrap();
            };
            assert_eq!(guards(&|| mac(1000, PolyPath::Avx2)), 1, "avx2, 1000 B");
            assert_eq!(guards(&|| mac(100, PolyPath::Avx2)), 0, "avx2, 100 B");
            assert_eq!(guards(&|| mac(1000, PolyPath::Scalar)), 0, "scalar");
            if ifma() {
                assert_eq!(guards(&|| mac(1000, PolyPath::Ifma)), 1, "ifma, 1000 B");
                // Two whole groups and the AVX2 kernel's range below: one
                // guard, IFMA's; what it leaves is too short for AVX2.
                assert_eq!(guards(&|| mac(2047, PolyPath::Ifma)), 1, "ifma, 2047 B");
                // Below the IFMA minimum the AVX2 kernel takes it.
                assert_eq!(guards(&|| mac(200, PolyPath::Ifma)), 1, "ifma path, 200 B");
            }
            // Through `update`, two calls that reach a kernel and one that
            // does not.
            assert_eq!(
                guards(&|| {
                    let mut m = <Poly1305 as Mac>::new(&[9u8; 32]).unwrap();
                    m.update(&[0x5au8; 1000]);
                    m.update(&[0x5au8; 40]);
                    m.update(&[0x5au8; 300]);
                    let _ = m.finalize();
                }),
                2,
                "update"
            );
            // One vector Poly1305 run per AEAD message from 128 bytes up:
            // the ciphertext; the AAD, padding and lengths are too short.
            // None on the AVX2 backend from one group up, whose stitched
            // path's Poly1305 is radix 2^64 on `MUL`, not on the list.
            let want = if best_backend() == Backend::Avx2 {
                0
            } else {
                1
            };
            for len in [1000usize, 2048, 2100] {
                assert_eq!(guards(&|| seal(len)), want, "seal, {len} B");
            }
            // Under a group the AVX2 backend still runs the vector Poly1305.
            assert_eq!(guards(&|| seal(400)), 1, "seal, 400 B");
            assert_eq!(guards(&|| seal(100)), 0, "seal, 100 B");
        }
    }

    /// The short path wipes its keystream and its Poly1305 key when it
    /// returns, whichever way it returns. Each guard is observed at its drop:
    /// with the wipe deleted from `Scratch`'s `Drop`, the keystream is still in
    /// the array and `dirty` is non-zero, so this fails.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_short_path_wipes_its_keystream_and_key() {
        use scratch::probe;
        if !avx2() {
            println!("no AVX2; the short path was not exercised");
            return;
        }
        let c = ChaCha20Poly1305::new(&[7u8; 32]).unwrap();
        let nonce = [3u8; 12];
        for len in [40usize, 64, 128] {
            let mut buf = std::vec![5u8; len];
            let mut tag = [0u8; 16];
            probe::reset();
            c.seal_detached(&nonce, b"aad", &mut buf, &mut tag).unwrap();
            assert_eq!(probe::snapshot(), (1, 0), "seal ({len} B): scratch wiped");
            let mut forged = tag;
            forged[0] ^= 1;
            let mut copy = buf.clone();
            probe::reset();
            assert!(c.open_detached(&nonce, b"aad", &mut copy, &forged).is_err());
            assert_eq!(
                probe::snapshot(),
                (1, 0),
                "refused open ({len} B): scratch wiped"
            );
            probe::reset();
            c.open_detached(&nonce, b"aad", &mut buf, &tag).unwrap();
            assert_eq!(probe::snapshot(), (1, 0), "open ({len} B): scratch wiped");
        }
    }

    /// The eight-block AVX2 kernel stores each group's keystream word by
    /// word in an array before XORing it in; that array is wiped once the
    /// message is done. Three groups and a tail on the AVX2 backend: one
    /// guard dropped, clear. With the wipe deleted from `Scratch`'s `Drop`
    /// the last group's keystream is still in it, and this fails. A
    /// message shorter than a group creates no array at all.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_eight_block_kernel_wipes_its_keystream() {
        use scratch::probe;
        if !avx2() {
            println!("no AVX2; the eight-block kernel was not exercised");
            return;
        }
        let k = [7u8; 32];
        let n = [3u8; 12];
        let mut data = std::vec![5u8; 3 * avx2::STRIDE + 40];
        probe::reset();
        xor_keystream(Backend::Avx2, &k, &n, 1, &mut data).unwrap();
        assert_eq!(probe::snapshot(), (1, 0), "three groups and a tail");
        let mut short = [5u8; avx2::STRIDE - 1];
        probe::reset();
        xor_keystream(Backend::Avx2, &k, &n, 1, &mut short).unwrap();
        assert_eq!(probe::snapshot(), (0, 0), "under a group");
    }

    /// The stitched AVX2 path holds its secrets in `Scratch` guards: block 0
    /// and the one-time Poly1305 key taken from it, the eight-block kernel's
    /// `words` (its key-bearing starting rows and keystream), and, sealing a
    /// tail of more than one block, the tail group's keystream. Each is
    /// dropped, clear, exactly once per message; a guard unwrapped to a plain
    /// array drops out of the count, and a `Drop` that does not wipe leaves
    /// it dirty. Called directly, so an AVX-512 CPU checks it too.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_stitched_path_wipes_its_scratch() {
        use scratch::probe;
        if !avx2() {
            println!("no AVX2; the stitched path was not exercised");
            return;
        }
        let c = ChaCha20Poly1305::new(&[7u8; 32]).unwrap();
        let n = [3u8; 12];
        // Whole groups; a tail sealed by one more group; a one-block tail,
        // sealed by the block function.
        for (len, seal_drops) in [(1024, 3), (1000, 4), (1040, 3)] {
            let mut buf = std::vec![5u8; len];
            let mut tag = [0u8; 16];
            probe::reset();
            // SAFETY: `avx2()` confirmed AVX2.
            unsafe { c.stitched(&n, b"aad", &mut buf, &mut tag, true) }.unwrap();
            assert_eq!(probe::snapshot(), (seal_drops, 0), "seal, {len} B");
            let mut forged = tag;
            forged[0] ^= 1;
            let mut copy = buf.clone();
            probe::reset();
            // SAFETY: as above.
            let refused = unsafe { c.stitched(&n, b"aad", &mut copy, &mut forged, false) };
            assert!(refused.is_err());
            assert_eq!(probe::snapshot(), (3, 0), "refused open, {len} B");
            probe::reset();
            // SAFETY: as above.
            unsafe { c.stitched(&n, b"aad", &mut buf, &mut tag, false) }.unwrap();
            assert_eq!(probe::snapshot(), (3, 0), "open, {len} B");
        }
    }

    /// The stitched AVX2 path leaves none of the one-time Poly1305 key in the
    /// dead stack below it: not `r` (either word, nor `r1 + r1/4`), not `s`,
    /// as an eight-byte run at any offset. With `r` and one (message, tag)
    /// pair, `s` follows and the tag can be forged under that nonce. Each
    /// build spilled `r1` to a slot of `stitched`'s frame for the Poly1305
    /// loop over the associated data and the tail, which a seal whose tail is
    /// one block or less never wrote again (docs/CONSTANT_TIME.md,
    /// "ChaCha20-Poly1305 stitched on AVX2"). Seals and opens of whole groups,
    /// a tail sealed by a stitched group and a one-block tail, called
    /// directly so that an AVX-512 machine runs it too. Optimised builds
    /// only, as `gcm.rs`'s: unoptimised, every local has a slot of its own.
    #[cfg(all(target_arch = "x86_64", feature = "std", not(debug_assertions)))]
    #[test]
    fn the_stitched_path_leaves_no_poly1305_key_in_dead_stack() {
        use std::hint::black_box;
        const REGION: usize = 32 * 1024;
        #[inline(never)]
        fn paint() {
            let mut b = [0xA5u8; REGION + 4096];
            black_box(&mut b);
        }
        #[inline(never)]
        fn here() -> usize {
            let m = 0u8;
            black_box(&m) as *const u8 as usize
        }
        #[inline(never)]
        fn call(f: &mut dyn FnMut()) {
            f();
        }
        /// Paint, call `f`, and read back the `REGION` bytes below.
        #[inline(never)]
        fn image(f: &mut dyn FnMut()) -> std::vec::Vec<u8> {
            let mut out = std::vec![0u8; REGION];
            let top = here();
            paint();
            call(f);
            for (i, o) in out.iter_mut().enumerate() {
                // SAFETY: below this frame, inside what `paint` wrote, so
                // mapped and readable; nothing else writes it meanwhile.
                *o = unsafe { core::ptr::read_volatile((top - REGION + i) as *const u8) };
            }
            out
        }
        if !avx2() {
            println!("no AVX2; the stitched path was not exercised");
            return;
        }
        let c = ChaCha20Poly1305::new(&[0x6du8; 32]).unwrap();
        let nonce = [
            0x91u8, 0x22, 0xb3, 0x44, 0xd5, 0x66, 0xf7, 0x18, 0x29, 0x3a, 0x4b, 0x5c,
        ];
        let key = c.poly_key(&nonce).unwrap();
        let word = |i: usize| u64::from_le_bytes(key[8 * i..8 * i + 8].try_into().unwrap());
        let r0 = word(0) & 0x0fff_fffc_0fff_ffff;
        let r1 = word(1) & 0x0fff_fffc_0fff_fffc;
        let words = [
            ("r0", r0),
            ("r1", r1),
            ("r1 + r1/4", r1 + (r1 >> 2)),
            ("s0", word(2)),
            ("s1", word(3)),
        ];
        let mut found = std::vec::Vec::new();
        for len in [1024usize, 1000, 1040] {
            for open in [false, true] {
                let mut buf = std::vec![0x5au8; len];
                let mut tag = [0u8; 16];
                // SAFETY: `avx2()` confirmed AVX2.
                unsafe { c.stitched(&nonce, b"aad", &mut buf, &mut tag, true) }.unwrap();
                let img = image(&mut || {
                    // SAFETY: as above.
                    let r = unsafe { c.stitched(&nonce, b"aad", &mut buf, &mut tag, !open) };
                    black_box(r).unwrap();
                });
                for (name, w) in words {
                    let w = w.to_le_bytes();
                    for (i, run) in img.windows(8).enumerate() {
                        if run == w {
                            found.push(std::format!(
                                "{} {len} B: {name} at {} below",
                                if open { "open" } else { "seal" },
                                REGION - i
                            ));
                        }
                    }
                }
            }
        }
        assert!(found.is_empty(), "{found:?}");
    }

    /// The eight-block AVX2 keystream leaves none of the key, and none of the
    /// keystream, in the dead stack below it. The kernel keeps its starting
    /// rows for the feed-forward, eight copies of each key word among them,
    /// and spills them and rows of keystream and round state to a frame that
    /// nothing wipes; without the scrub ([`EIGHT_SCRUB`]) this found all
    /// eight key words and three rows of keystream there
    /// (docs/CONSTANT_TIME.md, "The AVX2 ChaCha20 keystream"). Whole groups,
    /// groups and a pair tail, groups and a one-block tail, on the AVX2
    /// backend named, so that an AVX-512 machine runs it too, and on the
    /// backend the dispatch chooses; then the OpenSSH packet cipher, whose
    /// payload goes through [`chacha20_xor`], on the latter. Optimised builds
    /// only, as the stitched test.
    #[cfg(all(target_arch = "x86_64", feature = "std", not(debug_assertions)))]
    #[test]
    fn the_avx2_keystream_leaves_no_key_in_dead_stack() {
        use std::hint::black_box;
        const REGION: usize = 32 * 1024;
        #[inline(never)]
        fn paint() {
            let mut b = [0xA5u8; REGION + 4096];
            black_box(&mut b);
        }
        #[inline(never)]
        fn here() -> usize {
            let m = 0u8;
            black_box(&m) as *const u8 as usize
        }
        #[inline(never)]
        fn call(f: &mut dyn FnMut()) {
            f();
        }
        /// Paint, call `f`, and read back the `REGION` bytes below.
        #[inline(never)]
        fn image(f: &mut dyn FnMut()) -> std::vec::Vec<u8> {
            let mut out = std::vec![0u8; REGION];
            let top = here();
            paint();
            call(f);
            for (i, o) in out.iter_mut().enumerate() {
                // SAFETY: below this frame, inside what `paint` wrote, so
                // mapped and readable; nothing else writes it meanwhile.
                *o = unsafe { core::ptr::read_volatile((top - REGION + i) as *const u8) };
            }
            out
        }
        /// Each key word as a four-byte run, and each eight bytes of the
        /// keystream of `blocks` blocks from `counter`, at any offset.
        fn secrets(
            key: &[u8; 32],
            nonce: &[u8; 12],
            counter: u32,
            blocks: u32,
            img: &[u8],
            what: &str,
            found: &mut std::vec::Vec<std::string::String>,
        ) {
            for (i, w) in key.chunks_exact(4).enumerate() {
                for (at, run) in img.windows(4).enumerate() {
                    if run == w {
                        found.push(std::format!(
                            "{what}: key word {i} at {} below",
                            REGION - at
                        ));
                    }
                }
            }
            let mut block = [0u8; 64];
            for b in 0..blocks {
                chacha20_block(key, counter.wrapping_add(b), nonce, &mut block);
                for (j, w) in block.chunks_exact(8).enumerate() {
                    for (at, run) in img.windows(8).enumerate() {
                        if run == w {
                            found.push(std::format!(
                                "{what}: keystream block {b} bytes {} at {} below",
                                8 * j,
                                REGION - at
                            ));
                        }
                    }
                }
            }
        }
        if !avx2() {
            println!("no AVX2; the eight-block kernel was not exercised");
            return;
        }
        let key = [
            0x3c, 0x91, 0x7e, 0x02, 0xd4, 0x5b, 0xa8, 0x6f, 0x11, 0xe9, 0x27, 0xc3, 0x8d, 0x40,
            0xf6, 0x5a, 0x9b, 0x2e, 0x73, 0xbd, 0x08, 0xc5, 0x64, 0x1f, 0xe2, 0x37, 0x99, 0x4a,
            0xd1, 0x86, 0x0c, 0x7bu8,
        ];
        let nonce = [
            0x91u8, 0x22, 0xb3, 0x44, 0xd5, 0x66, 0xf7, 0x18, 0x29, 0x3a, 0x4b, 0x5c,
        ];
        let mut found = std::vec::Vec::new();
        for backend in [Backend::Avx2, best_backend()] {
            for len in [512usize, 1000, 1024, 1100, 4096] {
                let mut buf = std::vec![0x5au8; len];
                let img = image(&mut || {
                    black_box(xor_keystream(backend, &key, &nonce, 7, &mut buf)).unwrap();
                });
                let blocks = (len as u32).div_ceil(64);
                let what = std::format!("{backend:?} {len} B");
                secrets(&key, &nonce, 7, blocks, &img, &what, &mut found);
            }
        }
        let mut both = [0u8; 64];
        both[..32].copy_from_slice(&key);
        both[32..].copy_from_slice(&[0x77u8; 32]);
        let ssh = crate::openssh::ChaCha20Poly1305::new(&both).unwrap();
        let mut ssh_nonce = [0u8; 12];
        ssh_nonce[4..].copy_from_slice(&5u64.to_be_bytes());
        for len in [516usize, 2052] {
            let mut packet = std::vec![0x5au8; len];
            let mut tag = [0u8; 16];
            for open in [false, true] {
                let img = image(&mut || {
                    let r = if open {
                        ssh.open(5, &mut packet, &tag)
                    } else {
                        ssh.seal(5, &mut packet, &mut tag)
                    };
                    black_box(r).unwrap();
                });
                let blocks = (len as u32 - 4).div_ceil(64);
                let what = std::format!("openssh {} {len} B", if open { "open" } else { "seal" });
                secrets(&key, &ssh_nonce, 1, blocks, &img, &what, &mut found);
            }
        }
        assert!(found.is_empty(), "{found:?}");
    }

    /// Under `--cfg ic_no_avx512` the sixteen-block kernel must not be chosen,
    /// or the AVX2-only measurement would be measuring AVX-512 after all.
    #[test]
    #[cfg(all(ic_no_avx512, target_arch = "x86_64", feature = "std"))]
    fn no_avx512_build_never_selects_the_zmm_kernel() {
        assert!(!zmm_available());
        assert_ne!(best_backend(), Backend::Zmm);
    }

    /// The eight-way path must produce the same keystream as the block path.
    ///
    /// RFC 8439's vectors do not establish this. The longest of them is 114
    /// bytes and the AVX2 stride is 512, so on this machine they exercise the
    /// scalar path exclusively and would pass with the vector code producing
    /// anything at all. This builds the expected keystream one block at a time
    /// -- the function the RFC vectors do validate -- and compares.
    ///
    /// Lengths straddle the stride in both directions, including several whole
    /// groups plus a tail, because the dispatch splits there and an off-by-one
    /// in the split is the likely error rather than a wrong round function.
    ///
    /// The same holds for the sixteen-block AVX-512 kernel, whose stride is
    /// 1024, and for both together: on that backend a message is cut into
    /// sixteen-block groups, then eight-block ones, then single blocks. So
    /// every length from 0 to 2100 is run -- each split, each tail -- on
    /// every backend this CPU has, at several counters, from an unaligned
    /// start, with data that is not all zeros.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_wide_keystreams_match_the_block_function() {
        let mut backends = std::vec![Backend::Portable];
        if avx2() {
            backends.push(Backend::Avx2);
        }
        if zmm_available() && avx2() {
            backends.push(Backend::Zmm);
        }
        if backends.len() < 3 {
            println!("only {backends:?} on this CPU; the others were not exercised");
        }

        let key: [u8; 32] = core::array::from_fn(|i| 0x5a ^ (i as u8).wrapping_mul(37));
        let nonce: [u8; 12] = core::array::from_fn(|i| 0x21 + i as u8);
        let data: std::vec::Vec<u8> = (0..2101 + 3)
            .map(|i| ((i as u32).wrapping_mul(0x9e37_79b9) >> 13) as u8)
            .collect();

        let mut checked = 0;
        for &backend in &backends {
            for counter in [0u32, 1, 15, 16, 17, 1000] {
                // The reference: one block at a time, no grouping, once for
                // the longest length; every shorter one is a prefix of it.
                let mut expect = data[3..].to_vec();
                let mut block = [0u8; 64];
                for (i, chunk) in expect.chunks_mut(64).enumerate() {
                    chacha20_block(&key, counter + i as u32, &nonce, &mut block);
                    for (d, b) in chunk.iter_mut().zip(block.iter()) {
                        *d ^= b;
                    }
                }
                for len in 0..=2100usize {
                    // Three bytes in, so no kernel sees an aligned buffer.
                    let mut buf = data.clone();
                    let region = &mut buf[3..3 + len];
                    xor_keystream(backend, &key, &nonce, counter, region).unwrap();
                    assert_eq!(
                        &buf[3..3 + len],
                        &expect[..len],
                        "{backend:?} and the block function differ at {len} bytes, counter {counter}"
                    );
                    assert_eq!(buf[..3], data[..3], "{backend:?} wrote before the buffer");
                    assert_eq!(
                        buf[3 + len..],
                        data[3 + len..],
                        "{backend:?} wrote past the buffer"
                    );
                    checked += 1;
                }
            }
        }
        assert_eq!(
            checked,
            backends.len() * 6 * 2101,
            "the comparison did not run"
        );

        // And the public entry point, which picks the best backend itself,
        // at lengths well past one group.
        for len in [65536usize, 65536 + 1000, 200_000] {
            let mut actual = std::vec![0u8; len];
            chacha20_xor(&key, &nonce, 7, &mut actual).unwrap();
            let mut expect = std::vec![0u8; len];
            xor_keystream(Backend::Portable, &key, &nonce, 7, &mut expect).unwrap();
            assert!(actual == expect, "chacha20_xor differs at {len} bytes");
        }
    }

    /// The AVX2 backend, whose eight-block kernel transposes its keystream
    /// in registers (`avx2::xor_transposed`), against the portable one: every
    /// length either side of each multiple of 16 up to 4096 -- which includes
    /// each multiple of 64 and of the kernel's 512-byte stride -- and random
    /// lengths below 4096, under random keys, nonces and counters and random
    /// data, from a random offset into the buffer, checking the bytes either
    /// side are untouched. A transpose that swapped two words, two blocks or
    /// the two halves of a block shows at any length of a group or more.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_avx2_keystream_matches_the_portable_one_at_random_lengths() {
        if !avx2() {
            println!("no AVX2; the eight-block kernel was not exercised");
            return;
        }
        let mut rng = Mix(0x6a09_e667_f3bc_c908);
        let mut lengths: Vec<usize> = (1..=256)
            .flat_map(|k| [16 * k - 1, 16 * k, 16 * k + 1])
            .filter(|&l| l <= 4096)
            .collect();
        lengths.push(0);
        for _ in 0..1000 {
            lengths.push(rng.below(4097));
        }
        let mut checked = 0;
        for &len in &lengths {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            rng.bytes(&mut key);
            rng.bytes(&mut nonce);
            // Far enough from the end that no length runs the counter out.
            let counter = (rng.next() as u32) & 0x7fff_ffff;
            let offset = rng.below(32);
            let mut source = std::vec![0u8; offset + len + 8];
            rng.bytes(&mut source);
            let mut expect = source.clone();
            xor_keystream(
                Backend::Portable,
                &key,
                &nonce,
                counter,
                &mut expect[offset..offset + len],
            )
            .unwrap();
            let mut actual = source.clone();
            xor_keystream(
                Backend::Avx2,
                &key,
                &nonce,
                counter,
                &mut actual[offset..offset + len],
            )
            .unwrap();
            assert!(
                actual == expect,
                "AVX2 and portable differ at {len} bytes, offset {offset}, counter {counter}"
            );
            checked += 1;
        }
        assert_eq!(checked, lengths.len(), "the comparison did not run");
        assert!(checked > 1700, "too few lengths: {checked}");
    }

    /// The counter is 32 bits and must not wrap: a message whose blocks would
    /// run past the last counter is refused whole, on every backend, before
    /// anything is written; one that ends on the last counter is accepted.
    #[test]
    fn the_counter_is_refused_before_it_wraps() {
        let key = [3u8; 32];
        let nonce = [4u8; 12];
        // `mut` is used only where there is a backend to add; on other
        // targets it is a warning, and an aarch64 clippy run is -D warnings.
        #[cfg_attr(not(all(target_arch = "x86_64", feature = "std")), allow(unused_mut))]
        let mut backends = std::vec![Backend::Portable];
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        {
            if avx2() {
                backends.push(Backend::Avx2);
            }
            if zmm_available() && avx2() {
                backends.push(Backend::Zmm);
            }
        }
        for backend in backends {
            for (counter, len) in [(u32::MAX, 65), (u32::MAX - 3, 1024), (u32::MAX - 15, 1025)] {
                let mut buf = std::vec![0u8; len];
                let err = xor_keystream(backend, &key, &nonce, counter, &mut buf).unwrap_err();
                assert_eq!(err.kind(), ic_core::ErrorKind::CounterExhausted);
                assert!(
                    buf.iter().all(|&b| b == 0),
                    "{backend:?} wrote before refusing"
                );
            }
            // Ending exactly on the last counter is allowed, and the last
            // block is the block function's at u32::MAX.
            let mut buf = std::vec![0u8; 1024];
            xor_keystream(backend, &key, &nonce, u32::MAX - 15, &mut buf).unwrap();
            let mut last = [0u8; 64];
            chacha20_block(&key, u32::MAX, &nonce, &mut last);
            assert_eq!(buf[960..], last[..], "{backend:?}");
        }
    }

    /// Say which path this build will take.
    #[test]
    fn the_active_chacha_path_is_reported() {
        println!("chacha20 backend: {:?}", best_backend());
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        println!(
            "poly1305: {}",
            if avx2() { "AVX2 (4 lanes)" } else { "scalar" }
        );
    }
    use ic_core::codec::{hex, unhex};

    #[test]
    fn rfc8439_chacha20_keystream_vector() {
        let key: Vec<u8> = (0..32u8).collect();
        let mut nonce = [0u8; 12];
        nonce[3] = 0x09;
        nonce[7] = 0x4a;
        let mut data = [0u8; 64];
        chacha20_xor(&key, &nonce, 1, &mut data).unwrap();
        assert_eq!(
            hex(&data),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
    }

    #[test]
    fn rfc8439_chacha20_encryption_vector() {
        let key: Vec<u8> = (0..32u8).collect();
        let mut nonce = [0u8; 12];
        nonce[7] = 0x4a;
        let mut data =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        chacha20_xor(&key, &nonce, 1, &mut data).unwrap();
        assert_eq!(
            hex(&data),
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"
        );
    }

    #[test]
    fn rfc8439_poly1305_vector() {
        let key =
            unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").unwrap();
        let tag = Poly1305::mac(&key, b"Cryptographic Forum Research Group").unwrap();
        assert_eq!(hex(&tag), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    #[test]
    fn poly1305_streaming_matches_one_shot() {
        let key = [0x11u8; 32];
        let data: Vec<u8> = (0..100u8).collect();
        for split in [0usize, 1, 15, 16, 17, 50, 100] {
            let mut m = Poly1305::new(&key).unwrap();
            m.update(&data[..split]);
            m.update(&data[split..]);
            assert_eq!(
                m.finalize(),
                Poly1305::mac(&key, &data).unwrap(),
                "split at {split}"
            );
        }
    }

    #[test]
    fn rfc8439_aead_vector() {
        let key =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").unwrap();
        let nonce = unhex("070000004041424344454647").unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7").unwrap();
        let mut buf =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();

        let c = ChaCha20Poly1305::new(&key).unwrap();
        let mut tag = [0u8; 16];
        c.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
        assert_eq!(
            hex(&buf),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
        );
        assert_eq!(hex(&tag), "1ae10b594f09e26a7e902ecbd0600691");

        c.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(
            &buf[..],
            &b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."[..]
        );
    }

    #[test]
    fn aead_rejects_tampering_and_wipes() {
        let c = ChaCha20Poly1305::new(&[1u8; 32]).unwrap();
        let mut buf = b"secret".to_vec();
        let mut tag = [0u8; 16];
        c.seal_detached(&[2u8; 12], b"", &mut buf, &mut tag)
            .unwrap();
        tag[15] ^= 0x80;
        assert!(c.open_detached(&[2u8; 12], b"", &mut buf, &tag).is_err());
        assert_eq!(buf, vec![0u8; 6]);

        // Each path: short, the AVX-512 backend's scattered group (with and
        // without whole groups, and with its sixteenth block), and whole
        // kilobytes. A flipped ciphertext byte or tag bit is refused and the
        // buffer wiped; the untouched message opens.
        for len in [6usize, 300, 1000, 1500, 2048] {
            for flip in [None, Some(0usize), Some(len - 1), Some(len)] {
                let msg: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
                let mut buf = msg.clone();
                let mut tag = [0u8; 16];
                c.seal_detached(&[2u8; 12], b"ad", &mut buf, &mut tag)
                    .unwrap();
                match flip {
                    Some(i) if i < len => buf[i] ^= 1,
                    Some(_) => tag[0] ^= 1,
                    None => {}
                }
                let opened = c.open_detached(&[2u8; 12], b"ad", &mut buf, &tag);
                if flip.is_none() {
                    assert!(opened.is_ok(), "{len} bytes did not open");
                    assert_eq!(buf, msg, "{len} bytes did not round-trip");
                } else {
                    assert!(opened.is_err(), "{len} bytes, flip {flip:?}, opened");
                    assert!(buf.iter().all(|&b| b == 0), "{len} bytes not wiped");
                }
            }
        }
    }

    /// The four-at-a-time Poly1305 must agree with the one-at-a-time path.
    ///
    /// RFC 8439's Poly1305 vector is 34 bytes and the group is 64, so it never
    /// reaches `absorb4`: it would pass with the grouped arithmetic returning
    /// anything. This drives both over lengths either side of the boundary and
    /// compares the tags.
    ///
    /// The powers are the likely error. `r^2`, `r^3` and `r^4` are built from
    /// `r` at construction, and a multiply that reduces wrongly, or passes the
    /// key addend where it wants five times `r`, produces powers that are
    /// self-consistent and wrong -- which every short vector still accepts.
    /// The grouped path at the top of its range.
    ///
    /// Four products are summed before one reduction, so the reduction's
    /// carries are four times what the one-block path gives it. With every
    /// message limb at its largest -- a message of `0xff` bytes, which a
    /// peer can simply send -- the last carry times five can exceed 32 bits,
    /// and so can the first carry itself. For fifteen releases the reduction
    /// held both in a `u32`: where they did not fit, a build with overflow
    /// checks stopped, and one without them computed a wrong tag. The test
    /// beside this one could not see it, because its message bytes are
    /// spread evenly and such sums never come near the top.
    ///
    /// So this is the same comparison on the inputs that reach it: the
    /// largest message limbs, under keys whose `r` is as large as clamping
    /// allows and under ordinary ones.
    #[test]
    fn the_grouped_poly1305_agrees_with_the_serial_one_at_its_largest_carries() {
        let mut keys = Vec::new();
        // r with every bit that clamping leaves: 0x0ffffffc0ffffffc0ffffffc0fffffff.
        let mut largest = [0xffu8; 32];
        largest[..16].copy_from_slice(&[
            0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff,
            0xff, 0x0f,
        ]);
        keys.push(largest);
        keys.push([0xffu8; 32]);
        for seed in 0u8..62 {
            let mut key = [0u8; 32];
            for (i, b) in key.iter_mut().enumerate() {
                *b = (i as u8)
                    .wrapping_mul(0x9d)
                    .wrapping_add(seed.wrapping_mul(0x3b))
                    ^ seed;
            }
            keys.push(key);
        }

        let mut checked = 0;
        for key in &keys {
            for fill in [0xffu8, 0xfe, 0x80] {
                for len in [64usize, 128, 129, 192, 256, 1024] {
                    let data = vec![fill; len];
                    let grouped = Poly1305::mac(key, &data).unwrap();

                    let mut serial = Poly1305::new(key).unwrap();
                    for chunk in data.chunks(16) {
                        serial.absorb_block(chunk);
                    }
                    assert_eq!(
                        grouped,
                        serial.finalize(),
                        "grouped and serial Poly1305 differ: {len} bytes of {fill:#04x}"
                    );
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 64 * 3 * 6, "the comparison did not run");
    }

    #[test]
    fn the_grouped_poly1305_agrees_with_the_serial_one() {
        let key = [0x8eu8; 32];

        let mut checked = 0;
        for len in [
            0usize, 1, 15, 16, 17, 31, 32, 63, 64, 65, 79, 80, 127, 128, 129, 255, 256, 1023, 1024,
            1025,
        ] {
            let data: Vec<u8> = (0..len)
                .map(|i| ((i as u64).wrapping_mul(0x9e37_79b9) >> 5) as u8)
                .collect();

            let grouped = Poly1305::mac(&key, &data).unwrap();

            // The reference: absorb_block only, never absorb4.
            let mut serial = Poly1305::new(&key).unwrap();
            for chunk in data.chunks(16) {
                serial.absorb_block(chunk);
            }
            let serial = serial.finalize();

            assert_eq!(
                grouped, serial,
                "grouped and serial Poly1305 differ at {len} bytes"
            );
            checked += 1;
        }
        assert_eq!(checked, 20, "the comparison did not run");
    }

    /// The path the AVX2 test checks: AVX2 where the CPU has it, named so
    /// that a CPU with IFMA, whose `update` would take that instead, still
    /// runs it.
    fn avx2_path() -> PolyPath {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if avx2() {
            return PolyPath::Avx2;
        }
        PolyPath::Scalar
    }

    /// Poly1305 of `data` under `key`, its bulk on `path`.
    fn mac_on(key: &[u8; 32], data: &[u8], path: PolyPath) -> [u8; 16] {
        let mut m = Poly1305::new(key).unwrap();
        m.update_on(data, path);
        m.finalize()
    }

    /// The one-block-at-a-time reference: `absorb_block` only.
    fn mac_serial(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
        let mut m = Poly1305::new(key).unwrap();
        for chunk in data.chunks(16) {
            m.absorb_block(chunk);
        }
        m.finalize()
    }

    /// splitmix64, for test inputs.
    struct Mix(u64);
    impl Mix {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn bytes(&mut self, out: &mut [u8]) {
            for b in out {
                *b = self.next() as u8;
            }
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// The IFMA Poly1305 must agree with the one-block-at-a-time path.
    ///
    /// Random keys, messages and lengths, every length to 1100 under a few
    /// keys, and the inputs where a carry dropped or a limb held too narrow
    /// would show: the largest clamped `r`, all-`0xff` messages, `r = 0`.
    /// Each input is also split, the first part absorbed by the scalar path,
    /// so the IFMA path starts from an arbitrary accumulator.
    #[test]
    fn the_ifma_poly1305_agrees_with_the_serial_one() {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        let path = if ifma() {
            PolyPath::Ifma
        } else {
            println!("no AVX-512 IFMA on this CPU; the IFMA path was not exercised");
            return;
        };
        #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
        let path = PolyPath::Scalar;

        let mut rng = Mix(0x1f2e_3d4c_5b6a_7988);
        let mut largest = [0xffu8; 32];
        largest[..16].copy_from_slice(&[
            0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff,
            0xff, 0x0f,
        ]);
        let mut zero_r = [0u8; 32];
        rng.bytes(&mut zero_r[16..]);
        let mut keys = vec![largest, [0xffu8; 32], zero_r];
        for _ in 0..3 {
            let mut k = [0u8; 32];
            rng.bytes(&mut k);
            keys.push(k);
        }
        let ones = vec![0xffu8; 20_000];
        let mut random = vec![0u8; 20_000];
        rng.bytes(&mut random);
        let zeros = vec![0u8; 20_000];

        let mut checked = 0usize;
        // Every length to 1100, three sources, six keys.
        for key in &keys {
            for source in [&ones, &random, &zeros] {
                for len in 0..=1100 {
                    let data = &source[..len];
                    assert_eq!(
                        mac_on(key, data, path),
                        mac_serial(key, data),
                        "{len} bytes under key {key:02x?}"
                    );
                    checked += 1;
                }
            }
        }
        // Random keys, lengths and splits.
        for i in 0..3000 {
            let mut key = [0u8; 32];
            rng.bytes(&mut key);
            let source = match i % 3 {
                0 => &ones,
                1 => &random,
                _ => &zeros,
            };
            let len = if i % 4 == 0 {
                rng.below(20_000)
            } else {
                rng.below(2_000)
            };
            let start = rng.below(source.len() - len + 1);
            let data = &source[start..start + len];
            let want = mac_serial(&key, data);
            assert_eq!(mac_on(&key, data, path), want, "{len} bytes, case {i}");
            let split = rng.below(len + 1);
            let mut m = Poly1305::new(&key).unwrap();
            m.update_on(&data[..split], PolyPath::Scalar);
            m.update_on(&data[split..], path);
            assert_eq!(m.finalize(), want, "{len} bytes split at {split}, case {i}");
            checked += 2;
        }
        assert_eq!(
            checked,
            6 * 3 * 1101 + 2 * 3000,
            "the comparison did not run"
        );
    }

    /// The IFMA path from an accumulator at the largest limbs the scalar
    /// code leaves (`reduce`: limb 1 below `2^26 + 2^15`, the others below
    /// `2^26`), and from random ones, against the serial path from the same
    /// accumulator.
    #[test]
    fn the_ifma_poly1305_takes_any_accumulator() {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        {
            if !ifma() {
                println!("no AVX-512 IFMA on this CPU; the IFMA path was not exercised");
                return;
            }
            let mut rng = Mix(0x0bad_cafe_f00d_d00d);
            let top = [
                (1 << 26) - 1,
                (1 << 26) + (1 << 15) - 1,
                (1 << 26) - 1,
                (1 << 26) - 1,
                (1 << 26) - 1,
            ];
            let mut checked = 0;
            for i in 0..2000 {
                let mut key = [0u8; 32];
                rng.bytes(&mut key);
                let acc: [u32; 5] = if i % 2 == 0 {
                    top
                } else {
                    core::array::from_fn(|j| (rng.next() % (top[j] as u64 + 1)) as u32)
                };
                let groups = 2 + rng.below(11);
                let mut data = vec![0xffu8; groups * 128];
                if i % 4 >= 2 {
                    rng.bytes(&mut data);
                }
                let mut want = Poly1305::new(&key).unwrap();
                want.acc = acc;
                for block in data.chunks(16) {
                    want.absorb_block(block);
                }
                let mut got = Poly1305::new(&key).unwrap();
                got.acc = acc;
                // SAFETY: `ifma()` confirmed AVX-512F and IFMA; `data` is a
                // nonzero whole number of 128-byte groups.
                got.acc =
                    reduce(unsafe { poly_ifma::absorb(&got.acc, &got.r, &got.powers, &data) });
                assert_eq!(got.finalize(), want.finalize(), "case {i}, {groups} groups");
                checked += 1;
            }
            assert_eq!(checked, 2000, "the comparison did not run");
        }
    }

    /// With `r = 1` and `s = 0` the tag is the sum of the blocks (each with its
    /// `2^128` bit) reduced modulo `p = 2^130 - 5`, so messages can be chosen
    /// whose sum lands at and around multiples of `p`: where the IFMA path's
    /// lane sums and their carry back to radix `2^26`, and then the final
    /// reduction, meet their edge cases.
    #[test]
    fn the_ifma_poly1305_reduces_at_and_around_multiples_of_p() {
        // 192-bit little-endian words, enough for sums of up to 32 blocks.
        type Big = [u64; 3];
        fn add(a: Big, b: Big) -> Big {
            let (x0, c0) = a[0].overflowing_add(b[0]);
            let (x1, c1) = a[1].overflowing_add(b[1]);
            let (x1, c2) = x1.overflowing_add(c0 as u64);
            [x0, x1, a[2] + b[2] + c1 as u64 + c2 as u64]
        }
        fn sub(a: Big, b: Big) -> Big {
            let (x0, b0) = a[0].overflowing_sub(b[0]);
            let (x1, b1) = a[1].overflowing_sub(b[1]);
            let (x1, b2) = x1.overflowing_sub(b0 as u64);
            [x0, x1, a[2] - b[2] - b1 as u64 - b2 as u64]
        }
        fn less(a: Big, b: Big) -> bool {
            (a[2], a[1], a[0]) < (b[2], b[1], b[0])
        }
        let p: Big = [u64::MAX - 4, u64::MAX, 3];
        let block_max: Big = [u64::MAX, u64::MAX, 0];
        let one: Big = [1, 0, 0];
        let mut key = [0u8; 32];
        key[0] = 1;

        let mut checked = 0;
        for blocks in [16usize, 17, 24, 31] {
            // Sums of `blocks` blocks lie in [blocks * 2^128, blocks * 2^129).
            let floor: Big = [0, 0, blocks as u64];
            for k in 1u64..16 {
                let mut kp: Big = [0; 3];
                for _ in 0..k {
                    kp = add(kp, p);
                }
                for delta in -3i64..=3 {
                    let mut target = kp;
                    for _ in 0..delta.unsigned_abs() {
                        target = if delta < 0 {
                            sub(target, one)
                        } else {
                            add(target, one)
                        };
                    }
                    if less(target, floor) {
                        continue;
                    }
                    // Hand out what lies above the floor, a block's worth at a time.
                    let mut rest = sub(target, floor);
                    let mut data = Vec::with_capacity(blocks * 16);
                    for _ in 0..blocks {
                        let v = if less(rest, block_max) {
                            rest
                        } else {
                            block_max
                        };
                        rest = sub(rest, v);
                        data.extend_from_slice(&v[0].to_le_bytes());
                        data.extend_from_slice(&v[1].to_le_bytes());
                    }
                    if rest != [0; 3] {
                        continue;
                    }
                    let want = mac_serial(&key, &data);
                    // The tag is the sum mod p, mod 2^128: delta mod p.
                    let expect = if delta >= 0 {
                        delta as u128
                    } else {
                        // p + delta, mod 2^128: 2^130 - 5 + delta = -5 + delta mod 2^128.
                        (delta - 5) as i128 as u128
                    };
                    assert_eq!(u128::from_le_bytes(want), expect, "serial: {k}p {delta:+}");
                    assert_eq!(
                        Poly1305::mac(&key, &data).unwrap(),
                        want,
                        "{blocks} blocks, {k}p {delta:+}"
                    );
                    #[cfg(all(target_arch = "x86_64", feature = "std"))]
                    for path in [PolyPath::Avx2, PolyPath::Ifma] {
                        if (path == PolyPath::Ifma && !ifma()) || !avx2() {
                            continue;
                        }
                        assert_eq!(
                            mac_on(&key, &data, path),
                            want,
                            "{path:?}, {blocks} blocks, {k}p {delta:+}"
                        );
                    }
                    checked += 1;
                }
            }
        }
        assert!(checked > 100, "only {checked} sums were checked");
    }

    /// The AVX2 Poly1305 must agree with the one-block-at-a-time path.
    ///
    /// `update` hands it every whole 64-byte group of an input of 128 bytes
    /// or more, so this runs every length from 0 to 600 and some far longer,
    /// in one call and split where the buffering, the vector path and the
    /// scalar tail meet, under the largest clamped `r` and ordinary keys, on
    /// message bytes that are all `0xff` -- the largest limbs, where a carry
    /// dropped or held too narrow shows -- and on mixed ones.
    #[test]
    fn the_avx2_poly1305_agrees_with_the_serial_one() {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if !avx2() {
            println!("no AVX2 on this CPU; the vector path was not exercised");
        }
        let mut largest = [0xffu8; 32];
        largest[..16].copy_from_slice(&[
            0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff,
            0xff, 0x0f,
        ]);
        let ordinary: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x9d) ^ 0x3b);
        let mixed: Vec<u8> = (0..70_000u32)
            .map(|i| (i.wrapping_mul(0x9e37_79b9) >> 11) as u8)
            .collect();
        let ones = vec![0xffu8; 70_000];

        let serial = |key: &[u8; 32], data: &[u8]| {
            let mut m = Poly1305::new(key).unwrap();
            for chunk in data.chunks(16) {
                m.absorb_block(chunk);
            }
            m.finalize()
        };

        let mut lengths: Vec<usize> = (0..=600).collect();
        lengths.extend([1023, 1024, 1025, 4096, 16_383, 16_384, 16_385, 69_999]);
        let mut checked = 0;
        for key in [&largest, &ordinary] {
            for source in [&ones, &mixed] {
                for &len in &lengths {
                    let data = &source[..len];
                    let want = serial(key, data);
                    assert_eq!(mac_on(key, data, avx2_path()), want, "{len} bytes");
                    // Split so that a buffered partial block, a vector run
                    // and a scalar tail all occur in one tag.
                    for split in [1usize, 15, 17, 64, 129] {
                        if split > len {
                            continue;
                        }
                        let mut m = Poly1305::new(key).unwrap();
                        m.update_on(&data[..split], avx2_path());
                        m.update_on(&data[split..], avx2_path());
                        assert_eq!(m.finalize(), want, "{len} bytes split at {split}");
                    }
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 2 * 2 * lengths.len(), "the comparison did not run");
    }

    /// The AEAD, on whichever kernels this CPU selects, must give what the
    /// portable forms give: the one-block keystream over the message and then
    /// the one-block Poly1305 over the ciphertext. Every length from 0 to 600
    /// and some far longer, with and without associated data, sealed and
    /// opened, from unaligned buffers.
    #[test]
    fn the_aead_matches_the_portable_forms() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| 0x40 + i as u8);
        let c = ChaCha20Poly1305::new(&key).unwrap();
        let reference = |aad: &[u8], pt: &[u8]| {
            let mut ct = pt.to_vec();
            xor_keystream(Backend::Portable, &key, &nonce, 1, &mut ct).unwrap();
            let mut block = [0u8; 64];
            chacha20_block(&key, 0, &nonce, &mut block);
            let mut m = Poly1305::new(&block[..32]).unwrap();
            let mut mac_input = aad.to_vec();
            mac_input.resize(aad.len().div_ceil(16) * 16, 0);
            mac_input.extend_from_slice(&ct);
            mac_input.resize(mac_input.len().div_ceil(16) * 16, 0);
            mac_input.extend_from_slice(&(aad.len() as u64).to_le_bytes());
            mac_input.extend_from_slice(&(ct.len() as u64).to_le_bytes());
            for chunk in mac_input.chunks(16) {
                m.absorb_block(chunk);
            }
            (ct, m.finalize())
        };
        let source: Vec<u8> = (0..70_000u32)
            .map(|i| (i.wrapping_mul(0x2545_f491) >> 7) as u8)
            .collect();
        // Every length to 1100 reaches each split of the AVX-512 backend's
        // scattered group: last blocks from one to sixteen, the sixteenth
        // (past 960 bytes) by the one-block function, and none at 1024.
        let mut lengths: Vec<usize> = (0..=1100).collect();
        lengths.extend([
            2047,
            2048 + 961,
            4096 + 5,
            16_383,
            16_384,
            16_385,
            32_768 + 1000,
            69_000,
        ]);
        for aad in [&b""[..], &b"0123456789abcdefXYZ"[..]] {
            for &len in &lengths {
                let pt = &source[1..1 + len];
                let (want_ct, want_tag) = reference(aad, pt);
                let mut buf = source[..1 + len].to_vec();
                let mut tag = [0u8; 16];
                c.seal_detached(&nonce, aad, &mut buf[1..], &mut tag)
                    .unwrap();
                assert!(buf[1..] == want_ct[..], "ciphertext at {len} bytes");
                assert_eq!(tag, want_tag, "tag at {len} bytes");
                c.open_detached(&nonce, aad, &mut buf[1..], &tag).unwrap();
                assert!(&buf[1..] == pt, "round trip at {len} bytes");
            }
        }

        // The short path (to 192 bytes) and the radix-2^64 tag (to 256 bytes
        // of associated data and ciphertext together) with associated data
        // of every length to 48, from an unaligned start, either side of both
        // limits; and a forged tag refused there, with the buffer wiped.
        let aad_all = &source[3..3 + 48];
        let mut checked = 0;
        for aad_len in 0..=48 {
            let aad = &aad_all[..aad_len];
            for len in 0..=300 {
                let pt = &source[1..1 + len];
                let (want_ct, want_tag) = reference(aad, pt);
                let mut buf = source[..1 + len].to_vec();
                let mut tag = [0u8; 16];
                c.seal_detached(&nonce, aad, &mut buf[1..], &mut tag)
                    .unwrap();
                assert!(buf[1..] == want_ct[..], "ciphertext at {len}+{aad_len}");
                assert_eq!(tag, want_tag, "tag at {len}+{aad_len}");
                let mut forged = tag;
                forged[(len + aad_len) % 16] ^= 0x10;
                let mut copy = buf.clone();
                assert!(c
                    .open_detached(&nonce, aad, &mut copy[1..], &forged)
                    .is_err());
                assert!(
                    copy[1..].iter().all(|&b| b == 0),
                    "a refused open left output at {len}+{aad_len}"
                );
                c.open_detached(&nonce, aad, &mut buf[1..], &tag).unwrap();
                assert!(&buf[1..] == pt, "round trip at {len}+{aad_len}");
                checked += 1;
            }
        }
        assert_eq!(checked, 49 * 301, "the comparison did not run");
    }

    /// The stitched AVX2 AEAD (`ChaCha20Poly1305::stitched`) against the
    /// two-pass form it stands in for -- the AVX2 keystream, then `tag` --
    /// called directly, so that a CPU whose dispatch takes the AVX-512 path
    /// still checks it. Random keys, nonces, data and associated data of
    /// random length to 80, at every message length from 0 to 4096, so every
    /// remainder mod 16 and mod 512 and every count of whole groups to eight,
    /// and a few longer, from an unaligned start. Opening is checked to
    /// return the plaintext, and to refuse, leaving zeros, a tag, a byte of
    /// ciphertext or a byte of associated data with one bit flipped.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_stitched_aead_matches_the_two_pass_one() {
        if !avx2() {
            println!("no AVX2 on this CPU; the stitched path was not exercised");
            return;
        }
        let mut rng = Mix(0x5717_c4ed_0c4a_c4a2);
        let mut lengths: Vec<usize> = (0..=4096).collect();
        lengths.extend([8191, 8192, 16_384 + 3, 65_536 + 511]);
        let mut checked = 0;
        for &len in &lengths {
            let mut key = [0u8; 32];
            rng.bytes(&mut key);
            let mut nonce = [0u8; 12];
            rng.bytes(&mut nonce);
            let mut aad = vec![0u8; rng.below(81)];
            rng.bytes(&mut aad);
            let mut pt = vec![0u8; 1 + len];
            rng.bytes(&mut pt);
            let c = ChaCha20Poly1305::new(&key).unwrap();

            let mut want = pt[1..].to_vec();
            xor_keystream(Backend::Avx2, &key, &nonce, 1, &mut want).unwrap();
            let want_tag = c.tag(&nonce, &aad, &want).unwrap();

            let mut buf = pt.clone();
            let mut tag = [0u8; 16];
            // SAFETY: `avx2()` confirmed AVX2.
            unsafe { c.stitched(&nonce, &aad, &mut buf[1..], &mut tag, true) }.unwrap();
            assert!(buf[1..] == want[..], "ciphertext at {len}+{}", aad.len());
            assert_eq!(tag, want_tag, "tag at {len}+{}", aad.len());

            let refused = |ct: &[u8], aad: &[u8], mut t: [u8; 16], what: &str| {
                let mut copy = ct.to_vec();
                // SAFETY: as above.
                let r = unsafe { c.stitched(&nonce, aad, &mut copy[1..], &mut t, false) };
                assert!(r.is_err(), "{what} accepted at {len}");
                assert!(
                    copy[1..].iter().all(|&b| b == 0),
                    "{what} refused at {len} but left output"
                );
            };
            let mut forged = tag;
            forged[rng.below(16)] ^= 1 << rng.below(8);
            refused(&buf, &aad, forged, "a forged tag");
            if len > 0 {
                let mut bad = buf.clone();
                bad[1 + rng.below(len)] ^= 1 << rng.below(8);
                refused(&bad, &aad, tag, "a flipped ciphertext bit");
            }
            if !aad.is_empty() {
                let mut bad = aad.clone();
                let i = rng.below(bad.len());
                bad[i] ^= 1 << rng.below(8);
                refused(&buf, &bad, tag, "a flipped associated-data bit");
            }

            let mut t = tag;
            // SAFETY: as above.
            unsafe { c.stitched(&nonce, &aad, &mut buf[1..], &mut t, false) }.unwrap();
            assert!(buf[1..] == pt[1..], "round trip at {len}");
            checked += 1;
        }
        assert_eq!(checked, lengths.len(), "the comparison did not run");
    }

    /// The radix-2^64 Poly1305 at the top of its bounds: every message bit
    /// set, under the largest `r` clamping allows and under ordinary keys,
    /// against the 26-bit one-block path that the RFC 8439 vector validates.
    /// `h2` reaches its largest values only with message limbs this large,
    /// and the fold of everything above 2^130 is what a wrong bound breaks.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_short_poly1305_agrees_at_its_largest_limbs() {
        let mut keys = Vec::new();
        let mut largest = [0xffu8; 32];
        largest[..16].copy_from_slice(&[
            0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff,
            0xff, 0x0f,
        ]);
        keys.push(largest);
        keys.push([0xffu8; 32]);
        keys.push([0u8; 32]);
        for seed in 0u8..29 {
            keys.push(core::array::from_fn(|i| {
                (i as u8)
                    .wrapping_mul(0x9d)
                    .wrapping_add(seed.wrapping_mul(0x3b))
                    ^ seed
            }));
        }
        let mut checked = 0;
        for key in &keys {
            for fill in [0xffu8, 0xfe, 0x00] {
                for aad_len in [0usize, 1, 15, 16, 17, 64] {
                    for len in 0..=192 {
                        let aad = vec![fill; aad_len];
                        let ct = vec![fill; len];
                        let mut input = aad.clone();
                        input.resize(aad_len.div_ceil(16) * 16, 0);
                        input.extend_from_slice(&ct);
                        input.resize(input.len().div_ceil(16) * 16, 0);
                        input.extend_from_slice(&(aad_len as u64).to_le_bytes());
                        input.extend_from_slice(&(len as u64).to_le_bytes());
                        let mut serial = Poly1305::new(key).unwrap();
                        for block in input.chunks(16) {
                            serial.absorb_block(block);
                        }
                        assert_eq!(
                            poly64::aead_tag(key, &aad, &ct),
                            serial.finalize(),
                            "{len} bytes and {aad_len} of {fill:#04x}"
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, 32 * 3 * 6 * 193, "the comparison did not run");
    }

    /// The final reduction, which takes `h - p` only when `h >= p`: random
    /// inputs reach that with probability about 2^-128, so no test of
    /// random or patterned messages above ever has. With `r = 1` the
    /// accumulator is the sum of the blocks, each with its 2^128 bit, so a
    /// first block chosen against the lengths block puts `h` at `p + d`
    /// exactly, for `d` from -2 to 4. The tag is then known by the rule, `(h
    /// mod p + s) mod 2^128` with `s = 0`: `d` itself at and above `p`, `2^128
    /// - 5 + d` below it. Both Poly1305 forms are held to that.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_short_poly1305_reduces_at_and_above_p() {
        let mut key = [0u8; 32];
        key[0] = 1;
        // aad empty, 32 bytes of ciphertext: blocks m1, 0, and (0, 32).
        let lens = 32u128 << 64;
        for d in -2i128..=4 {
            // 2^128 - 5 + d - lens, so that m1 + 2^128 + 2^128 + lens + 2^128
            // is 2^130 - 5 + d.
            let m1 = 0u128
                .wrapping_sub(5)
                .wrapping_add(d as u128)
                .wrapping_sub(lens);
            let mut ct = [0u8; 32];
            ct[..16].copy_from_slice(&m1.to_le_bytes());
            let want = if d >= 0 {
                d as u128
            } else {
                (u128::MAX - 4).wrapping_add(d as u128)
            };
            let got = poly64::aead_tag(&key, &[], &ct);
            assert_eq!(u128::from_le_bytes(got), want, "radix 2^64, h = p + {d}");

            let mut serial = Poly1305::new(&key).unwrap();
            serial.absorb_block(&ct[..16]);
            serial.absorb_block(&ct[16..]);
            serial.absorb_block(&lens.to_le_bytes());
            assert_eq!(
                u128::from_le_bytes(serial.finalize()),
                want,
                "radix 2^26, h = p + {d}"
            );
        }
    }

    /// `r^2`, `r^3` and `r^4` must be powers of `r`.
    ///
    /// Checked against repeated single multiplication, which the RFC vector
    /// validates, so a wrong multiplier in the precomputation fails here rather
    /// than showing up as a wrong tag on long inputs only.
    #[test]
    fn the_poly1305_powers_are_powers_of_r() {
        let m = Poly1305::new(&[0x3bu8; 32]).unwrap();
        let mut expect = m.r;
        for (i, stored) in m.powers.iter().enumerate() {
            expect = reduce(mul_unreduced(expect, m.r, five_times(m.r)));
            assert_eq!(*stored, expect, "power {} is not r^{}", i, i + 2);
        }
        assert_ne!(m.powers[0], m.powers[1]);
        assert_ne!(m.powers[0], m.r);
    }

    /// Hex with whitespace, as the draft prints it.
    fn spaced_hex(s: &str) -> Vec<u8> {
        let s: std::string::String = s.split_whitespace().collect();
        let mut out = vec![0u8; s.len() / 2];
        ic_core::codec::hex_decode(s.as_bytes(), &mut out).unwrap();
        out
    }

    /// The key and nonce of draft-irtf-cfrg-xchacha-03's appendix A.3: the
    /// bytes 0x80..0x9f and 0x40..0x57, with the keystream vectors' nonce
    /// ending 0x58 instead.
    fn draft_key() -> [u8; 32] {
        core::array::from_fn(|i| 0x80 + i as u8)
    }

    /// draft-irtf-cfrg-xchacha-03 section 2.2.1.
    #[test]
    fn hchacha20_matches_the_draft() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 16] = spaced_hex("000000090000004a0000000031415927")
            .try_into()
            .unwrap();
        let subkey = hchacha20(&key, &nonce);
        assert_eq!(
            subkey.to_vec(),
            spaced_hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
        );
    }

    /// XChaCha20 as the draft's pseudocode in section 2.3.1 has it, built
    /// from the same subkey and nonce the AEAD uses.
    fn xchacha20_xor(key: &[u8; 32], nonce: &[u8; 24], counter: u32, data: &mut [u8]) {
        let (inner, n) = XChaCha20Poly1305 { key: *key }.inner(nonce).unwrap();
        chacha20_xor(&inner.key, &n, counter, data).unwrap();
    }

    /// draft-irtf-cfrg-xchacha-03 appendix A.3.2, at both block counters.
    #[test]
    fn xchacha20_keystream_matches_the_draft() {
        let nonce: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8 + u8::from(i == 23));
        let plaintext = spaced_hex(
            "5468652064686f6c65202870726f6e6f756e6365642022646f6c652229206973
             20616c736f206b6e6f776e2061732074686520417369617469632077696c6420
             646f672c2072656420646f672c20616e642077686973746c696e6720646f672e
             2049742069732061626f7574207468652073697a65206f662061204765726d61
             6e20736865706865726420627574206c6f6f6b73206d6f7265206c696b652061
             206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c
             757369766520616e6420736b696c6c6564206a756d70657220697320636c6173
             736966696564207769746820776f6c7665732c20636f796f7465732c206a6163
             6b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d6963
             2066616d696c792043616e696461652e",
        );
        let at_zero = spaced_hex(
            "4559abba4e48c16102e8bb2c05e6947f50a786de162f9b0b7e592a9b53d0d4e9
             8d8d6410d540a1a6375b26d80dace4fab52384c731acbf16a5923c0c48d3575d
             4d0d2c673b666faa731061277701093a6bf7a158a8864292a41c48e3a9b4c0da
             ece0f8d98d0d7e05b37a307bbb66333164ec9e1b24ea0d6c3ffddcec4f68e744
             3056193a03c810e11344ca06d8ed8a2bfb1e8d48cfa6bc0eb4e2464b74814240
             7c9f431aee769960e15ba8b96890466ef2457599852385c661f752ce20f9da0c
             09ab6b19df74e76a95967446f8d0fd415e7bee2a12a114c20eb5292ae7a349ae
             577820d5520a1f3fb62a17ce6a7e68fa7c79111d8860920bc048ef43fe84486c
             cb87c25f0ae045f0cce1e7989a9aa220a28bdd4827e751a24a6d5c62d790a663
             93b93111c1a55dd7421a10184974c7c5",
        );
        let at_one = spaced_hex(
            "7d0a2e6b7f7c65a236542630294e063b7ab9b555a5d5149aa21e4ae1e4fbce87
             ecc8e08a8b5e350abe622b2ffa617b202cfad72032a3037e76ffdcdc4376ee05
             3a190d7e46ca1de04144850381b9cb29f051915386b8a710b8ac4d027b8b050f
             7cba5854e028d564e453b8a968824173fc16488b8970cac828f11ae53cabd201
             12f87107df24ee6183d2274fe4c8b1485534ef2c5fbc1ec24bfc3663efaa08bc
             047d29d25043532db8391a8a3d776bf4372a6955827ccb0cdd4af403a7ce4c63
             d595c75a43e045f0cce1f29c8b93bd65afc5974922f214a40b7c402cdb91ae73
             c0b63615cdad0480680f16515a7ace9d39236464328a37743ffc28f4ddb324f4
             d0f5bbdc270c65b1749a6efff1fbaa09536175ccd29fb9e6057b307320d31683
             8a9c71f70b5b5907a66f7ea49aadc409",
        );
        for (counter, want) in [(0, at_zero), (1, at_one)] {
            let mut buf = plaintext.clone();
            xchacha20_xor(&draft_key(), &nonce, counter, &mut buf);
            assert_eq!(buf, want, "block counter {counter}");
        }
    }

    /// draft-irtf-cfrg-xchacha-03 appendix A.3.1 gives the one-time Poly1305
    /// key as well as the ciphertext, which separates a wrong subkey or nonce
    /// from a wrong tag.
    #[test]
    fn xchacha20_poly1305_derives_the_drafts_poly1305_key() {
        let nonce: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8);
        let (inner, n) = XChaCha20Poly1305 { key: draft_key() }
            .inner(&nonce)
            .unwrap();
        assert_eq!(n[..4], [0u8; 4], "the 32-bit fixed-common part");
        assert_eq!(
            inner.poly_key(&n).unwrap().to_vec(),
            spaced_hex("7b191f80f361f099094f6f4b8fb97df847cc6873a8f2b190dd73807183f907d5")
        );
    }

    /// Each half of the nonce matters, and only a 24-byte one is taken.
    ///
    /// The draft's vectors vary every nonce byte at once, so they would also
    /// pass against a construction that ignored some of them only if those
    /// bytes happened not to matter; this changes one byte of each half and
    /// requires the ciphertext to change.
    #[test]
    fn xchacha20_poly1305_uses_the_whole_nonce_and_refuses_other_lengths() {
        let c = XChaCha20Poly1305::new(&draft_key()).unwrap();
        let seal = |nonce: &[u8]| {
            let mut buf = *b"sixteen bytes!!!";
            let mut tag = [0u8; 16];
            c.seal_detached(nonce, b"", &mut buf, &mut tag)
                .map(|()| (buf, tag))
        };
        let base = [7u8; 24];
        let reference = seal(&base).unwrap();
        for at in [0, 15, 16, 23] {
            let mut other = base;
            other[at] ^= 1;
            assert_ne!(seal(&other).unwrap().0, reference.0, "nonce byte {at}");
        }
        for len in [0, 12, 16, 23, 25] {
            let err = seal(&vec![7u8; len]).unwrap_err();
            assert_eq!(
                err.kind(),
                ic_core::ErrorKind::InvalidLength,
                "{len}-byte nonce"
            );
        }
    }

    /// A random nonce is drawn once, used, and returned; and a forged tag
    /// wipes the buffer as the 96-bit AEAD's does.
    #[test]
    fn xchacha20_poly1305_seals_with_a_drawn_nonce_and_refuses_a_forgery() {
        struct Counting(u8, usize);
        impl RandomSource for Counting {
            fn fill(&mut self, out: &mut [u8]) -> Result<()> {
                self.1 += 1;
                for b in out.iter_mut() {
                    self.0 = self.0.wrapping_add(1);
                    *b = self.0;
                }
                Ok(())
            }
        }
        let c = XChaCha20Poly1305::new(&draft_key()).unwrap();
        let mut rng = Counting(0, 0);
        let mut buf = *b"attack at dawn";
        let mut tag = [0u8; 16];
        let nonce = c
            .seal_with_random_nonce(&mut rng, b"hdr", &mut buf, &mut tag)
            .unwrap();
        assert_eq!(rng.1, 1);
        assert_eq!(nonce, core::array::from_fn::<u8, 24, _>(|i| i as u8 + 1));

        let mut short = [0u8; 15];
        assert!(c
            .seal_with_random_nonce(&mut rng, b"hdr", &mut buf, &mut short)
            .is_err());
        assert_eq!(
            rng.1, 1,
            "nothing drawn for a buffer that cannot hold the tag"
        );

        let mut opened = buf;
        c.open_detached(&nonce, b"hdr", &mut opened, &tag).unwrap();
        assert_eq!(&opened, b"attack at dawn");

        let mut forged = tag;
        forged[0] ^= 1;
        let mut attempt = buf;
        let err = c
            .open_detached(&nonce, b"hdr", &mut attempt, &forged)
            .unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::AuthenticationFailed);
        assert_eq!(attempt, [0u8; 14], "wiped");
    }

    #[test]
    fn self_tests_pass() {
        XChaCha20Poly1305::self_test().unwrap();
        Poly1305::self_test().unwrap();
        ChaCha20Poly1305::self_test().unwrap();
    }
}
