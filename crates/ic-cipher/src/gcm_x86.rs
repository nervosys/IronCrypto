//! AES-GCM on x86-64 in one pass: counter mode and GHASH stitched together.
//!
//! # Why a fused kernel
//!
//! The generic GCM in [`crate::gcm`] runs counter mode over the whole buffer,
//! then GHASH over the whole buffer, through two separate calls. Each is fast
//! on its own, but the message crosses memory twice, the two units never run
//! at the same time, and every call recomputes `H = E_K(0)` and its powers.
//! At 64 bytes that per-call work was most of the cost.
//!
//! Here:
//!
//! - `H` and its powers `H^1..H^32` are computed once per key and wiped when
//!   it is dropped ([`HashKey`]): `H^1..H^8` when the key is set, the rest
//!   by the first message long enough to need them.
//! - Each iteration encrypts a group of counter blocks and, between the AES
//!   rounds, multiplies the previous group's ciphertext into the GHASH
//!   accumulator. The AES unit and the carry-less multiplier work in the same
//!   cycles instead of taking turns.
//! - GHASH is aggregated: a group of `n` blocks is
//!   `Y' = (Y ^ X0)*H^n ^ X1*H^(n-1) ^ .. ^ X(n-1)*H`, `n` independent
//!   products summed unreduced and reduced once. The algebra is the same
//!   distributivity argument as `gcm::Ghash::absorb4`. In the kernels each
//!   product is Karatsuba's, three carry-less multiplies instead of four,
//!   by a power of `H` twisted by `x^-1` ([`twist`]) so that the sum needs no
//!   one-bit correction and reduces with two more multiplies; the AAD, the
//!   tail and the length block use `clmul::product` and `clmul::reduce`
//!   unchanged ([`Pending`]).
//! - `E_K(J0)` is computed before a bulk loop, where its latency hides
//!   behind the loop's. Without one, the message tail and `J0` share one
//!   batch, so a short message costs one pass of AES latency; either way the
//!   tail, the length block and anything still queued share one reduction.
//!
//! Three kernels:
//!
//! - [`Kernel::Clmul8`]: AES-NI and `PCLMULQDQ`, eight blocks per iteration.
//!   Any CPU the existing AES-NI and GHASH backends run on.
//! - [`Kernel::Vaes256`]: `VAES` and `VPCLMULQDQ` on 256-bit registers,
//!   sixteen blocks per iteration, two per instruction. Chosen at run time
//!   when the CPU has them and AVX2 but not AVX-512.
//! - [`Kernel::Vaes512`]: the same instructions on 512-bit registers, four
//!   blocks per instruction and thirty-two per iteration, when the CPU also
//!   has AVX-512F and AVX-512BW. See the notes above `z32_ctr!` in `gcm_x86_asm` for why
//!   thirty-two and why stitched.
//!
//! The first two have their loops in [`crate::gcm_x86_asm`], which has the
//! schedule and what was measured; the third's are below.
//!
//! # Why the loops are written as `asm!`
//!
//! The intrinsics and the `vaes`/`vpclmulqdq`/`avx512*` target features were
//! stabilised in Rust 1.89, and this workspace promises 1.87. Without a build
//! script there is no way to `cfg` on the compiler version, and the 512-bit
//! kernel cannot even name a `zmm` register as an operand without the
//! `avx512f` target feature. So each bulk loop is one self-contained `asm!`
//! block: explicit registers, every one declared clobbered, inputs and
//! outputs through memory, in a function that is never inlined. The
//! 128-bit loop could have been intrinsics, and was; written out it keeps
//! every state in a register, which the compiler's version did not. The
//! tail, length block and tag are the shared intrinsic code. When the MSRV
//! reaches 1.89 the wide loops could become intrinsics, if the compiler then
//! does as well as the assembly.
//!
//! Executing one of the wide instructions on a CPU without it is an illegal
//! instruction, so they are only reachable with a [`Wide`] or [`Wide512`]
//! token, and the only way to get one is its `detect`. `--cfg ic_no_avx512`
//! makes `Wide512::detect` report false and `--cfg ic_no_vaes` both, so one
//! machine can test and measure each narrower kernel as the default.
//!
//! All build and pass the tests under 1.87 as well as the current compiler;
//! `cargo check` alone would not show that, because it never assembles.
//!
//! # Trusting it
//!
//! Every kernel is differentially tested against an independent
//! byte-at-a-time GCM built from the portable AES and the portable GHASH
//! multiply (`gcm::fused_tests`), each kernel forced in turn: every length
//! from 0 to 600 bytes, every AAD length from 0 to 100 and some far longer,
//! random keys and nonces, sealing and opening, every key size, nonces of
//! other lengths, buffers at every alignment, and counters arranged to wrap
//! inside a group. The specification vectors and Wycheproof run through
//! whichever kernel the CPU selects. Breaking a power of `H`, a counter
//! increment, a round key, a reduction term, or the stitched loop's source
//! offset each fails those tests; the specification vectors alone catch few
//! of them. The twisted reduction was also checked, before it was written,
//! against SP 800-38D's bit-serial multiply (docs/FIPS.md).
//!
//! # Constant-time properties
//!
//! Nothing here branches on or indexes by key, plaintext, or tag. The loop
//! bounds and the choice of kernel depend on the lengths and the CPU, which
//! are public. `AESENC` and `PCLMULQDQ` and their wide forms have
//! data-independent timing. `scripts/ct-audit` reads the 128- and 256-bit
//! loops' compiled form (`ct_probes`).
//!
//! # Safety
//!
//! The kernels are `#[target_feature]` functions and so callable only from an
//! `unsafe` block, and only after the features were detected; [`HashKey`]
//! carries the proof, because it can only be built by [`HashKey::new`] or
//! [`HashKey::new_in`], whose contract is that detection has happened. Inside, the raw-pointer loads and
//! stores are the only other unsafe operations, each bounded by a
//! `chunks_exact` or an explicit length -- and the `asm!` blocks, whose
//! contracts are on [`crate::gcm_x86_asm::zmm_groups`], [`crate::gcm_x86_asm::zmm32_groups`] and the functions of
//! [`crate::gcm_x86_asm`].

use core::arch::x86_64::*;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::clmul::{product, reduce};
use crate::gcm_x86_asm::twist;
use ic_core::Zeroize;

const BLOCK: usize = 16;
/// Bytes per iteration of the narrow kernel.
const NARROW: usize = BLOCK * 8;
/// Bytes per iteration of the 256-bit kernel, and of the 512-bit kernel's
/// shorter loop.
const WIDE: usize = BLOCK * 16;
/// Bytes per iteration of the 512-bit kernel's main loop.
const WIDE32: usize = BLOCK * 32;
/// Shortest single message that fills `H^17..H^32` immediately rather than
/// marking tier 1 [`WANTED`] on the first long message.
const FILL32_NOW: usize = 8192;
/// How many powers of `H` are kept: enough for one reduction per 32 blocks.
const NPOW: usize = 32;

/// Which fused kernel a key uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kernel {
    /// AES-NI and `PCLMULQDQ`, eight blocks per iteration.
    Clmul8,
    /// `VAES` and `VPCLMULQDQ` on 256-bit registers, sixteen per iteration.
    Vaes256,
    /// `VAES` and `VPCLMULQDQ` on 512-bit registers, thirty-two per iteration
    /// (sixteen in the loop that takes what the first does not), four per
    /// instruction.
    Vaes512,
}

/// Ask once per process whether every feature named is present, and cache
/// the answer.
macro_rules! cached_detect {
    ($($f:tt),+) => {{
        use core::sync::atomic::{AtomicU8, Ordering};
        static CACHED: AtomicU8 = AtomicU8::new(0);
        match CACHED.load(Ordering::Relaxed) {
            1 => true,
            2 => false,
            _ => {
                #[cfg(feature = "std")]
                let have = true $(&& std::arch::is_x86_feature_detected!($f))+;
                // Only `ct_probes` builds without `std`, and it runs nothing.
                #[cfg(not(feature = "std"))]
                let have = false;
                CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
                have
            }
        }
    }};
}

/// Proof that this CPU has AVX2, `VAES` and `VPCLMULQDQ`, as well as the
/// AES-NI, `PCLMULQDQ` and SSSE3 the narrow pieces use.
///
/// Zero-sized; the only constructor is [`Wide::detect`]. The wrappers around
/// the wide instructions take one, so they cannot be reached on a CPU that
/// would fault on them.
#[derive(Clone, Copy, Debug)]
pub struct Wide(());

impl Wide {
    /// The token, if the CPU has everything the 256-bit kernel uses.
    pub fn detect() -> Option<Wide> {
        // `--cfg ic_no_vaes` reports this false, and with it `Wide512`, for
        // measuring the AES-NI kernel that CPUs without VAES run.
        let have = !cfg!(ic_no_vaes)
            && cached_detect!("avx2", "vaes", "vpclmulqdq", "aes", "pclmulqdq", "ssse3");
        have.then_some(Wide(()))
    }
}

/// Proof that this CPU has, besides everything [`Wide`] proves, AVX-512F and
/// AVX-512BW: what the 512-bit kernel's `zmm` instructions need. `std`'s
/// detection also confirms that the OS saves the `zmm` state.
#[derive(Clone, Copy, Debug)]
pub struct Wide512(());

impl Wide512 {
    /// The token, if the CPU has everything the 512-bit kernel uses.
    pub fn detect() -> Option<Wide512> {
        // `--cfg ic_no_avx512` reports this false, for measuring the AVX2 paths.
        let have = Wide::detect().is_some()
            && !cfg!(ic_no_avx512)
            && cached_detect!("avx512f", "avx512bw");
        have.then_some(Wide512(()))
    }
}

/// The kernel this CPU would use.
pub fn best_kernel() -> Kernel {
    if Wide512::detect().is_some() {
        Kernel::Vaes512
    } else if Wide::detect().is_some() {
        Kernel::Vaes256
    } else {
        Kernel::Clmul8
    }
}

/// A kernel, with the proof that it can run here.
#[derive(Clone, Copy, Debug)]
enum Path {
    Narrow,
    Wide(Wide),
    Wide512(Wide512),
}

/// The per-key GHASH state: `H` and its powers, each computed once.
///
/// # Filled as messages need it
///
/// The powers come in three tiers. `H^1..H^8` are computed with the key:
/// every message's AAD, tail and length block multiply by them, and so does
/// the eight-block kernel. `H^9..H^16`, which only the sixteen-block loops
/// read, and `H^17..H^32`, which only the 512-bit kernel's thirty-two-block
/// loop reads, are computed by the first message that reaches such a loop,
/// and kept. A key set up for one short message, as HPKE and a TLS handshake
/// set them up, computed all thirty-two and wiped them again: about 130 ns
/// of the 280 that `Aes256Gcm::new` and its drop took, where the eager eight
/// take about 36 (2026-12-07, Zen 5, AES-256).
///
/// Whether a tier is filled depends on the lengths of the messages a key has
/// sealed or opened, which are public, and on nothing else. The powers
/// themselves are not branched on or indexed by.
///
/// A message is sealed through `&self`, so a tier is filled through shared
/// references: the tables are in an [`UnsafeCell`], and each lazy tier has a
/// state, [`EMPTY`] (or [`WANTED`]), [`FILLING`] or [`FULL`]. One thread
/// moves it to filling, writes the tier, and publishes it with a release
/// store; a reader uses a tier only after an acquire load has seen it full,
/// and a thread that finds it filling does not wait but runs the narrower
/// loop ([`HashKey::fill`]). Nothing writes a tier once it is full, so
/// readers never race a writer. Outside the tests every access is through a
/// raw pointer to the entry it touches, so a reader's view of the filled
/// entries does not overlap a writer's; the tests' `all_tables` makes a
/// reference to the whole tables, but only after both tiers are full, when
/// nothing writes them again.
///
/// Aligned, and `repr(C)` so that each table starts at a multiple of sixteen
/// bytes: the eight-block kernel's legacy-encoded `PCLMULQDQ` takes `twisted`
/// and `kara` as memory operands, which must be 16-byte aligned.
#[repr(C, align(64))]
pub(crate) struct HashKey {
    /// The tables, entries of a tier that is not filled left uninitialised:
    /// they are never read, and dropping wipes only what was filled.
    tables: UnsafeCell<MaybeUninit<Tables>>,
    /// `H` in GCM byte order, for deriving `J0` from a nonce that is not 96
    /// bits long.
    h: [u8; BLOCK],
    /// The states of the lazy tiers: `tiers[0]` for `H^9..H^16`, `tiers[1]`
    /// for `H^17..H^32`. The second is filled only after the first.
    tiers: [AtomicU8; 2],
    path: Path,
}

/// The tables of [`HashKey`]: `twisted` and `kara` hold `H^(32-i)` at entry `i`
/// (descending, so a group of `n` blocks takes the last `n` entries in order,
/// and the eager tier is the last eight); `powers` holds only the eight eager
/// untwisted powers `H^8..H^1` read by [`Pending`] and the first doubling;
/// `h16` holds untwisted `H^16`, written only when tier 0 fills, to seed the
/// final doubling to `H^17..H^32`.
#[repr(C)]
struct Tables {
    /// `twisted[i]` is `H^(32-i)` (byte-reversed) multiplied by `x^-1` in the
    /// field ([`twist`]), the form the assembly kernels multiply: their
    /// products need no one-bit correction, and are reduced with two
    /// carry-less multiplies instead of `clmul::reduce`'s shifts. Two or four
    /// adjacent entries are the multipliers one 256- or 512-bit register
    /// needs.
    twisted: [[u8; BLOCK]; NPOW],
    /// `kara[i]` is the XOR of the two 64-bit halves of `twisted[i]`, in both
    /// halves: the second factor of Karatsuba's middle product, with which
    /// the kernels multiply with three carry-less multiplies instead of four.
    kara: [[u8; BLOCK]; NPOW],
    /// `powers[i]` is `H^(EAGER - i)`, byte-reversed (`H^8..H^1`): the form
    /// `clmul::product` multiplies for the AAD, the tail and the length block
    /// (`Pending`), and the seed `H^8` for tier 0's doubling.
    powers: [[u8; BLOCK]; EAGER],
    /// `H^16`, byte-reversed: saved when tier 0 fills (`double8`) as the seed
    /// for tier 1's doubling (`double16`). Left uninitialised while tier 0 is
    /// empty or wanted.
    h16: [u8; BLOCK],
}

/// How many powers are computed with the key: what `Pending` and the
/// eight-block kernel read.
const EAGER: usize = 8;
/// A lazy tier's states.
pub(crate) const EMPTY: u8 = 0;
pub(crate) const FILLING: u8 = 1;
pub(crate) const FULL: u8 = 2;
pub(crate) const WANTED: u8 = 3;

// SAFETY: the tables are the only state written through `&self`, and only
// by `HashKey::fill`, under the protocol on `HashKey`: a lazy tier is written
// by the one thread that moved its state to `FILLING`, and read
// only after an acquire load has seen it `FULL`, which the writer's release
// store makes after its last write. The eager tier and `h` are written only
// through `&mut` before the key is shared. Everything else is immutable.
unsafe impl Sync for HashKey {}

impl HashKey {
    /// Compute `H` and its first powers under `keys`, for `kernel`.
    ///
    /// # Safety
    ///
    /// The CPU must have `aes`, `pclmulqdq` and `ssse3`. A wide `kernel` is
    /// granted only if its own detection succeeds; otherwise this falls back
    /// to the next narrower one, so that choice cannot be made unsafely.
    ///
    /// For the tests, the compiled-code probes' among them; AES-GCM keys
    /// through [`HashKey::new_in`].
    #[cfg(test)]
    pub(crate) unsafe fn new(rk: &[__m128i; 15], rounds: usize, kernel: Kernel) -> HashKey {
        let mut hk = HashKey::empty(Self::path_for(kernel));
        // SAFETY: the caller guarantees `aes`, `pclmulqdq` and `ssse3`.
        unsafe { compute_eager(rk, rounds, &mut hk) };
        hk
    }

    /// [`HashKey::new`] with every byte of the tables first set to `paint`,
    /// so that a test can tell an entry never written from one wiped.
    ///
    /// # Safety
    ///
    /// As [`HashKey::new`]: the CPU must have `aes`, `pclmulqdq` and `ssse3`.
    #[cfg(test)]
    unsafe fn new_painted(rk: &[__m128i; 15], rounds: usize, kernel: Kernel, paint: u8) -> HashKey {
        let mut hk = HashKey::empty(Self::path_for(kernel));
        // SAFETY: the tables are `size_of::<Tables>()` bytes, exclusively
        // borrowed through `&mut hk`.
        unsafe {
            core::ptr::write_bytes(
                hk.tables().cast::<u8>(),
                paint,
                core::mem::size_of::<Tables>(),
            )
        };
        // SAFETY: the caller guarantees `aes`, `pclmulqdq` and `ssse3`.
        unsafe { compute_eager(rk, rounds, &mut hk) };
        hk
    }

    /// [`HashKey::new`] in `slot`, where it lies: the table is stored there
    /// empty and its powers computed into it. Built in a local and returned,
    /// the table of `H`'s powers was copied out and left in a dead
    /// frame (docs/CONSTANT_TIME.md, "Keyed in place").
    ///
    /// # Safety
    ///
    /// As for [`HashKey::new`].
    pub(crate) unsafe fn new_in<'a>(
        slot: &'a mut Option<HashKey>,
        rk: &[__m128i; 15],
        rounds: usize,
        kernel: Kernel,
    ) -> &'a mut HashKey {
        let hk = slot.insert(HashKey::empty(Self::path_for(kernel)));
        // SAFETY: the caller guarantees `aes`, `pclmulqdq` and `ssse3`.
        unsafe { compute_eager(rk, rounds, hk) };
        hk
    }

    /// A key on `path` with no powers yet.
    fn empty(path: Path) -> HashKey {
        HashKey {
            tables: UnsafeCell::new(MaybeUninit::uninit()),
            h: [0u8; BLOCK],
            tiers: [AtomicU8::new(EMPTY), AtomicU8::new(EMPTY)],
            path,
        }
    }

    /// The path `kernel` runs on here: a wide kernel only where its own
    /// detection succeeds, otherwise the next narrower one.
    fn path_for(kernel: Kernel) -> Path {
        let w512 = match kernel {
            Kernel::Vaes512 => Wide512::detect(),
            _ => None,
        };
        let w256 = match kernel {
            Kernel::Vaes512 | Kernel::Vaes256 => Wide::detect(),
            Kernel::Clmul8 => None,
        };
        match (w512, w256) {
            (Some(t), _) => Path::Wide512(t),
            (None, Some(t)) => Path::Wide(t),
            (None, None) => Path::Narrow,
        }
    }

    /// Which kernel this key runs.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        match self.path {
            Path::Narrow => Kernel::Clmul8,
            Path::Wide(_) => Kernel::Vaes256,
            Path::Wide512(_) => Kernel::Vaes512,
        }
    }

    /// `H`, in GCM byte order.
    pub(crate) fn h(&self) -> &[u8; BLOCK] {
        &self.h
    }

    /// The tables, as a raw pointer: see the protocol on [`HashKey`].
    #[inline(always)]
    fn tables(&self) -> *mut Tables {
        self.tables.get().cast()
    }

    /// `H^(EAGER - i)`, byte-reversed, for `i < EAGER`.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn power(&self, i: usize) -> __m128i {
        assert!(i < EAGER);
        // SAFETY: entry `i < EAGER` of `powers` is in bounds and written
        // before `self` could be shared; the load is unaligned and through a
        // raw pointer, so no reference is made.
        unsafe {
            let p = core::ptr::addr_of!((*self.tables()).powers).cast::<[u8; BLOCK]>();
            _mm_loadu_si128(p.add(i).cast())
        }
    }

    /// The last `n` entries of `twisted` and of `kara`, `H^n..H^1`, as the
    /// assembly kernels take them. Every tier they reach must already be
    /// [`FULL`] ([`HashKey::sixteen`], [`HashKey::thirty_two`]): checked,
    /// since reading one that is not would read entries never written.
    /// Both are 16-byte aligned (`HashKey`'s layout).
    #[inline]
    fn last_powers(&self, n: usize) -> (*const u8, *const u8) {
        assert!(n <= NPOW);
        assert!(n <= EAGER || self.tiers[0].load(Ordering::Acquire) == FULL);
        assert!(n <= 2 * EAGER || self.tiers[1].load(Ordering::Acquire) == FULL);
        let t = self.tables();
        // SAFETY: `NPOW - n` is in bounds, and nothing is dereferenced.
        let (pw, pk) = unsafe {
            (
                core::ptr::addr_of!((*t).twisted)
                    .cast::<[u8; BLOCK]>()
                    .add(NPOW - n),
                core::ptr::addr_of!((*t).kara)
                    .cast::<[u8; BLOCK]>()
                    .add(NPOW - n),
            )
        };
        debug_assert!((pw as usize | pk as usize) & 15 == 0);
        (pw.cast(), pk.cast())
    }

    /// Whether a sixteen-block loop may run: `H^9..H^16` filled, now if
    /// need be. False only while another thread is filling them, or if a
    /// fill never finished; the message then runs the eight-block loop,
    /// which gives the same tag.
    #[inline]
    fn sixteen(&self) -> bool {
        self.ensure(0)
    }

    /// Whether the 512-bit kernel's thirty-two-block loop is to run, for
    /// a message of `data_len` bytes: once `H^17..H^32` are filled, or
    /// filled now because `data_len >= FILL32_NOW` or an earlier message also
    /// wanted them. Otherwise marks the tier [`WANTED`] and runs the
    /// sixteen-block loop. `H^9..H^16` must be [`FULL`].
    #[inline]
    fn thirty_two(&self, data_len: usize) -> bool {
        let state = &self.tiers[1];
        match state.load(Ordering::Acquire) {
            FULL => true,
            EMPTY if data_len < FILL32_NOW => {
                // Losing this exchange means another message got there
                // first, which the next one will see.
                let _ = state.compare_exchange(EMPTY, WANTED, Ordering::Relaxed, Ordering::Relaxed);
                false
            }
            _ => self.ensure(1),
        }
    }

    /// Whether lazy tier `tier` is [`FULL`], filling it if no thread has
    /// claimed it. `true` means an acquire load (or this thread's own fill)
    /// has seen it full, so its entries may be read.
    #[inline]
    fn ensure(&self, tier: usize) -> bool {
        // Acquire, pairing with the release store at the end of `fill`: it
        // is what makes the entries written before that store visible here.
        // On x86-64 every load is an acquire and every store a release, so
        // no test on this machine can catch either weakened to `Relaxed`;
        // only review protects them.
        self.tiers[tier].load(Ordering::Acquire) == FULL || self.fill(tier)
    }

    /// Fill lazy tier `tier` if this thread can claim it; whether it is
    /// now [`FULL`].
    ///
    /// Never waits. A thread that finds the tier being filled reports it
    /// not full, and its message runs the narrower loop. Waiting would
    /// spin for a whole time slice behind a preempted filler, livelock
    /// under strict priorities on one core, and deadlock a signal handler
    /// sealing with this key on the thread it interrupted mid-fill. For the
    /// same reason a fill that never finishes (a panic in it) leaves the
    /// tier [`FILLING`] for good rather than going back to empty: the key
    /// keeps working on the narrower loops, and dropping it still wipes the
    /// entries the fill may have written.
    #[cold]
    #[inline(never)]
    fn fill(&self, tier: usize) -> bool {
        debug_assert!(tier == 0 || self.tiers[0].load(Ordering::Acquire) == FULL);
        let state = &self.tiers[tier];
        let now = match state.load(Ordering::Acquire) {
            FULL => return true,
            FILLING => return false,
            now => now,
        };
        // `EMPTY` or `WANTED`: claim it. Losing means another thread
        // claimed it, or marked it wanted, since the load above.
        if state
            .compare_exchange(now, FILLING, Ordering::Acquire, Ordering::Acquire)
            .is_err()
        {
            return state.load(Ordering::Acquire) == FULL;
        }
        // The powers pass through the vector registers; cleared on every way
        // out, as `gcm::fast_into` clears them after the eager tier.
        let _wipe = ic_core::vregs::Wipe::new();
        // SAFETY: a `HashKey` exists only on a CPU with `pclmulqdq` and
        // `ssse3` (its constructors' contract). This thread alone moved the
        // state to `FILLING`, so it alone writes this tier, which no reader
        // touches until the store below. Tier 1 is filled only from tier 0,
        // which is `FULL` (the assertion above; `thirty_two`'s contract).
        unsafe {
            match tier {
                0 => double8(self.tables()),
                _ => double16(self.tables()),
            }
        }
        // Release, pairing with `ensure`'s acquire load; see there.
        state.store(FULL, Ordering::Release);
        true
    }

    /// Every tier filled, and the tables: safe to read through a reference
    /// once nothing is left to write them.
    #[cfg(test)]
    fn all_tables(&self) -> &Tables {
        assert!(self.ensure(0) && self.ensure(1));
        // SAFETY: every tier is `FULL`, so every entry is initialised and
        // nothing writes the tables again.
        unsafe { &*self.tables() }
    }

    /// Every stored power, twist and Karatsuba factor after filling all
    /// tiers. For the dead-stack test, which runs only in optimised builds.
    #[cfg(all(test, not(debug_assertions), feature = "std"))]
    pub(crate) fn all_entries(&self) -> std::vec::Vec<[u8; BLOCK]> {
        let t = self.all_tables();
        let mut out = std::vec::Vec::with_capacity(2 * NPOW + EAGER + 1);
        out.extend_from_slice(&t.twisted);
        out.extend_from_slice(&t.kara);
        out.extend_from_slice(&t.powers);
        out.push(t.h16);
        out
    }

    /// Force lazy tier `tier` into `state`, as another thread's unfinished
    /// fill would leave it.
    #[cfg(test)]
    pub(crate) fn force_tier(&self, tier: usize, state: u8) {
        self.tiers[tier].store(state, Ordering::Release);
    }

    /// The lazy tiers' states.
    #[cfg(test)]
    pub(crate) fn tier_states(&self) -> [u8; 2] {
        [
            self.tiers[0].load(Ordering::Acquire),
            self.tiers[1].load(Ordering::Acquire),
        ]
    }

    /// How many entries, from the end, hold powers: what dropping wipes.
    fn filled(&mut self) -> usize {
        // `FILLING` too: it cannot be seen through `&mut`, but if it were,
        // its entries could hold powers.
        let written = |s: u8| s == FULL || s == FILLING;
        if written(*self.tiers[1].get_mut()) {
            NPOW
        } else if written(*self.tiers[0].get_mut()) {
            2 * EAGER
        } else {
            EAGER
        }
    }
}

impl Drop for HashKey {
    fn drop(&mut self) {
        // As key-derived as `H` itself: every entry that was filled, and
        // only those, since the others were never written.
        //
        // One sixteen-byte volatile store per block and one fence for the
        // lot. Each block's `zeroize` was a loop and a fence of its own,
        // ninety-seven times, and that cost more than computing the table.
        //
        // One loop a table, not a chain of iterators: the chain's state,
        // built in a vector register, was left there after the drop -- a
        // tag and a pointer, public, but not the key object's bytes, so the
        // AES-NI residue test passed only while the struct's padding
        // happened to match it (docs/CONSTANT_TIME.md, "Keyed in place").
        //
        /// Zero `n` blocks from `p`.
        ///
        /// # Safety
        ///
        /// `p` must be valid for writes of `n` blocks.
        unsafe fn clear(p: *mut [u8; BLOCK], n: usize) {
            for i in 0..n {
                // SAFETY: as the caller guarantees, block `i < n` is
                // writable, and `[u8; 16]` has alignment 1. Volatile, so
                // that the stores are not removed as dead.
                unsafe { core::ptr::write_volatile(p.add(i), [0u8; BLOCK]) };
            }
        }
        let filled = self.filled();
        let from = NPOW - filled;
        let t = self.tables();
        // SAFETY: `from < NPOW`, so entries `from..NPOW` of `twisted` and
        // `kara`, all `EAGER` entries of `powers`, and `h16` (when tier 0 was
        // filled) are in bounds; `&mut self` excludes every other access.
        unsafe {
            clear(
                core::ptr::addr_of_mut!((*t).twisted)
                    .cast::<[u8; BLOCK]>()
                    .add(from),
                filled,
            );
            clear(
                core::ptr::addr_of_mut!((*t).kara)
                    .cast::<[u8; BLOCK]>()
                    .add(from),
                filled,
            );
            clear(
                core::ptr::addr_of_mut!((*t).powers).cast::<[u8; BLOCK]>(),
                EAGER,
            );
            if filled > EAGER {
                clear(core::ptr::addr_of_mut!((*t).h16), 1);
            }
            clear(&mut self.h, 1);
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// XOR the two 64-bit halves of `v` into both halves: Karatsuba's folded word.
#[inline]
#[target_feature(enable = "sse2")]
fn fold_halves(v: __m128i) -> __m128i {
    _mm_xor_si128(v, _mm_shuffle_epi32::<0x4e>(v))
}

/// Store eager power `p` (`H^(EAGER - idx)`, byte-reversed) into `powers[idx]`
/// and its twist and Karatsuba factor into `twisted`/`kara` at
/// `NPOW - EAGER + idx`; return `(twist, kara)`.
///
/// # Safety
///
/// `t` must be valid for writes of the eager tier, with `idx < EAGER`, and no
/// other thread may access those entries meanwhile.
#[inline]
#[target_feature(enable = "sse2")]
unsafe fn put_eager(t: *mut Tables, idx: usize, p: __m128i) -> (__m128i, __m128i) {
    let tw = twist(p);
    let k = fold_halves(tw);
    let i = NPOW - EAGER + idx;
    // SAFETY: as the caller guarantees; unaligned stores through raw pointers.
    unsafe {
        _mm_storeu_si128(core::ptr::addr_of_mut!((*t).powers[idx]).cast(), p);
        _mm_storeu_si128(core::ptr::addr_of_mut!((*t).twisted[i]).cast(), tw);
        _mm_storeu_si128(core::ptr::addr_of_mut!((*t).kara[i]).cast(), k);
    }
    (tw, k)
}

/// Store lazy power `p` (`H^(NPOW - i)`, byte-reversed) as its twist and
/// Karatsuba factor at `twisted[i]` and `kara[i]`.
///
/// # Safety
///
/// `t` must be valid for writes of entry `i < NPOW` of `twisted` and `kara`,
/// and no other thread may access those entries meanwhile.
#[inline]
#[target_feature(enable = "sse2")]
unsafe fn put_lazy(t: *mut Tables, i: usize, p: __m128i) {
    let tw = twist(p);
    let k = fold_halves(tw);
    // SAFETY: as the caller guarantees; unaligned stores through raw pointers.
    unsafe {
        _mm_storeu_si128(core::ptr::addr_of_mut!((*t).twisted[i]).cast(), tw);
        _mm_storeu_si128(core::ptr::addr_of_mut!((*t).kara[i]).cast(), k);
    }
}

/// Fill tier 0 (`H^9..H^16`, entries `16..24` of `twisted` and `kara`) from
/// `H^8` (`powers[0]`) and the eager tier's twists, saving untwisted `H^16`
/// into `h16` for tier 1.
///
/// # Safety
///
/// The CPU must have `pclmulqdq` and `ssse3`. The eager tier must be filled,
/// and no other thread may access entries `16..24` or `h16` meanwhile.
#[target_feature(enable = "pclmulqdq,ssse3")]
unsafe fn double8(t: *mut Tables) {
    // SAFETY: caller guarantees the eager tier is initialised and exclusive
    // write access to tier 0 and `h16`.
    unsafe {
        let top = _mm_loadu_si128(core::ptr::addr_of!((*t).powers[0]).cast());
        let fold = fold_halves(top);
        for j in 0..8 {
            let i = NPOW - 1 - j;
            let tw = _mm_loadu_si128(core::ptr::addr_of!((*t).twisted[i]).cast());
            let k = _mm_loadu_si128(core::ptr::addr_of!((*t).kara[i]).cast());
            let p = mul_twisted(top, fold, tw, k);
            put_lazy(t, i - 8, p);
            if j == 7 {
                _mm_storeu_si128(core::ptr::addr_of_mut!((*t).h16).cast(), p);
            }
        }
    }
}

/// Fill tier 1 (`H^17..H^32`, entries `0..16` of `twisted` and `kara`) from
/// `h16` (`H^16`) and the first sixteen entries' twists.
///
/// # Safety
///
/// The CPU must have `pclmulqdq` and `ssse3`. Tier 0 (including `h16`) must be
/// filled, and no other thread may access entries `0..16` meanwhile.
#[target_feature(enable = "pclmulqdq,ssse3")]
unsafe fn double16(t: *mut Tables) {
    // SAFETY: caller guarantees tier 0 is initialised and exclusive write
    // access to tier 1.
    unsafe {
        let top = _mm_loadu_si128(core::ptr::addr_of!((*t).h16).cast());
        let fold = fold_halves(top);
        for j in 0..16 {
            let i = NPOW - 1 - j;
            let tw = _mm_loadu_si128(core::ptr::addr_of!((*t).twisted[i]).cast());
            let k = _mm_loadu_si128(core::ptr::addr_of!((*t).kara[i]).cast());
            put_lazy(t, i - 16, mul_twisted(top, fold, tw, k));
        }
    }
}

/// `H = E_K(0)` under `(rk, rounds)` into `hk`, and the eager tier `H^1..H^8`.
///
/// Computes the three-level doubling tree (`H^1 -> H^2 -> H^3..H^4 -> H^5..H^8`)
/// directly in registers so intermediate powers are never reloaded from memory
/// after being stored to `Tables`.
#[target_feature(enable = "aes,pclmulqdq,ssse3")]
fn compute_eager(rk: &[__m128i; 15], rounds: usize, hk: &mut HashKey) {
    const { assert!(EAGER == 8 && NPOW == 4 * EAGER) };
    let h = aes1(rk, rounds, _mm_setzero_si128());
    // SAFETY: `hk.h` is 16 bytes; the store is unaligned.
    unsafe { _mm_storeu_si128(hk.h.as_mut_ptr() as *mut __m128i, h) };
    let t = hk.tables();
    // SAFETY: `&mut hk` excludes every other access, and `idx < EAGER` for
    // every `put_eager` call.
    unsafe {
        let h1 = _mm_shuffle_epi8(h, bswap());
        let (tw1, k1) = put_eager(t, 7, h1);

        let h2 = mul_twisted(h1, fold_halves(h1), tw1, k1);
        let (tw2, k2) = put_eager(t, 6, h2);

        let f2 = fold_halves(h2);
        let h3 = mul_twisted(h2, f2, tw1, k1);
        let h4 = mul_twisted(h2, f2, tw2, k2);
        let (tw3, k3) = put_eager(t, 5, h3);
        let (tw4, k4) = put_eager(t, 4, h4);

        let f4 = fold_halves(h4);
        let h5 = mul_twisted(h4, f4, tw1, k1);
        let h6 = mul_twisted(h4, f4, tw2, k2);
        let h7 = mul_twisted(h4, f4, tw3, k3);
        let h8 = mul_twisted(h4, f4, tw4, k4);
        let _ = put_eager(t, 3, h5);
        let _ = put_eager(t, 2, h6);
        let _ = put_eager(t, 1, h7);
        let _ = put_eager(t, 0, h8);
    }
}

/// `a * b` in GCM's field, for `a` byte-reversed and `tb` the twist of `b`
/// ([`twist`]), with the result byte-reversed: the multiply the assembly
/// kernels do, here for one block. `fa` is the XOR of `a`'s two halves and
/// `kb` that of `tb`'s, each in both halves, so that the middle product is
/// Karatsuba's, one carry-less multiply rather than two, as in the kernels.
///
/// Against a twisted factor the carry-less product is the 256-bit product
/// already aligned, and it reduces with two carry-less multiplies by the high
/// half of `x^-1`, as `gcm_x86_asm::x8_reduce!` does it -- each fold
/// multiplies the low half by `x^-64` modulo the field polynomial -- rather
/// than with the shifts `clmul::reduce` needs to realign an untwisted product.
#[inline]
#[target_feature(enable = "pclmulqdq,ssse3")]
fn mul_twisted(a: __m128i, fa: __m128i, tb: __m128i, kb: __m128i) -> __m128i {
    let lo = _mm_clmulepi64_si128::<0x00>(a, tb);
    let hi = _mm_clmulepi64_si128::<0x11>(a, tb);
    let mid = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128::<0x00>(fa, kb), lo), hi);
    let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
    let hi = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));
    // `x^-1`, byte-reversed: `0xc2000000_00000000` is its high half.
    let c = _mm_set_epi64x(0xc200_0000_0000_0000_u64 as i64, 1);
    let t = _mm_clmulepi64_si128::<0x10>(lo, c);
    let lo = _mm_xor_si128(_mm_shuffle_epi32::<0x4e>(lo), t);
    let t = _mm_clmulepi64_si128::<0x10>(lo, c);
    _mm_xor_si128(_mm_xor_si128(_mm_shuffle_epi32::<0x4e>(lo), hi), t)
}

/// Seal or open `data` in place and return the expected tag.
///
/// `j0` is the pre-counter block: the nonce and `00000001` for a 96-bit nonce,
/// otherwise the GHASH-derived value. The first block of keystream uses
/// `inc32(j0)`, and the tag is masked with `E_K(j0)`, exactly as
/// SP 800-38D §7.1. When opening, GHASH runs over `data` before it is
/// decrypted; the caller compares the tag and wipes `data` on a mismatch.
///
/// # Safety
///
/// `hk` must have been made by [`HashKey::new`] on this CPU; that establishes
/// every feature the selected kernel uses. `keys` is the AES-NI schedule.
pub(crate) unsafe fn seal_or_open(
    rk: &[__m128i; 15],
    rounds: usize,
    hk: &HashKey,
    j0: &[u8; BLOCK],
    aad: &[u8],
    data: &mut [u8],
    encrypting: bool,
) -> [u8; BLOCK] {
    match hk.path {
        // SAFETY: a `Wide512` token exists only when `Wide512::detect` found
        // AVX-512F and AVX-512BW on top of everything `Wide` proves.
        Path::Wide512(w) => unsafe {
            run_wide(Bulk::Zmm(w), rk, rounds, hk, j0, aad, data, encrypting)
        },
        // SAFETY: a `Wide` token exists only when `Wide::detect` found AVX2,
        // VAES, VPCLMULQDQ, AES-NI, PCLMULQDQ and SSSE3.
        Path::Wide(w) => unsafe {
            run_wide(Bulk::Ymm(w), rk, rounds, hk, j0, aad, data, encrypting)
        },
        // SAFETY: `HashKey::new`'s contract: AES-NI, PCLMULQDQ and SSSE3.
        Path::Narrow => unsafe { run_narrow(rk, rounds, hk, j0, aad, data, encrypting) },
    }
}

// ---------------------------------------------------------------------------
// Shared pieces.

/// Reverse all sixteen bytes: GCM order to the multiplier's, and back.
#[inline]
#[target_feature(enable = "sse2")]
fn bswap() -> __m128i {
    _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
}

/// Reverse bytes 12..16 only: turns the big-endian 32-bit counter field into
/// a native one in the top lane, so `_mm_add_epi32` is `inc32` -- it wraps
/// within those 32 bits and never carries into the nonce. Its own inverse.
#[inline]
#[target_feature(enable = "sse2")]
fn ctr_swap() -> __m128i {
    _mm_set_epi8(12, 13, 14, 15, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)
}

/// `J0`, loaded afresh where it is used. It is the nonce, which for HPKE
/// is secret: its first is the base nonce. Loaded once, it was kept in
/// `xmm6`, which the Windows x64 convention makes callee-saved, across the
/// calls that follow, and each callee that used `xmm6` saved it in its
/// frame, three copies nothing wiped. A volatile read makes each load a new
/// one, so `J0` lives in a register only from its load to its use
/// (docs/CONSTANT_TIME.md, "Keyed in place"). Not `black_box`: through it,
/// `probe_short` stopped inlining into its probe, and the probe's round
/// count and lengths were no longer constants.
#[inline]
#[target_feature(enable = "sse2")]
fn load(j0: &[u8; BLOCK]) -> __m128i {
    // SAFETY: `j0` is a reference, so valid for reads of its 16 bytes.
    let j0: [u8; BLOCK] = unsafe { core::ptr::read_volatile(j0) };
    // SAFETY: `j0` is 16 bytes; the load is unaligned.
    unsafe { _mm_loadu_si128(j0.as_ptr() as *const __m128i) }
}

/// The counter, kept with its last 32 bits native-endian.
struct Counter(__m128i);

impl Drop for Counter {
    fn drop(&mut self) {
        wipe(core::slice::from_mut(&mut self.0));
    }
}

impl Counter {
    /// The counter after `j0`: `inc32(j0)`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn after(j0: __m128i) -> Counter {
        Counter(_mm_add_epi32(
            _mm_shuffle_epi8(j0, ctr_swap()),
            _mm_set_epi32(1, 0, 0, 0),
        ))
    }

    /// This counter block, in GCM byte order, and step past it.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn next(&mut self) -> __m128i {
        let out = _mm_shuffle_epi8(self.0, ctr_swap());
        self.0 = _mm_add_epi32(self.0, _mm_set_epi32(1, 0, 0, 0));
        out
    }
}

/// One block through AES.
#[inline]
#[target_feature(enable = "aes")]
fn aes1(rk: &[__m128i; 15], rounds: usize, block: __m128i) -> __m128i {
    let mut b = _mm_xor_si128(block, rk[0]);
    for k in &rk[1..rounds] {
        b = _mm_aesenc_si128(b, *k);
    }
    _mm_aesenclast_si128(b, rk[rounds])
}

/// The first `N` of `s` through AES together.
#[inline]
#[target_feature(enable = "aes")]
fn aes_batch<const N: usize>(rk: &[__m128i; 15], rounds: usize, s: &mut [__m128i]) {
    let mut b = [_mm_setzero_si128(); N];
    for (x, v) in b.iter_mut().zip(s.iter()) {
        *x = _mm_xor_si128(*v, rk[0]);
    }
    for k in &rk[1..rounds] {
        for x in b.iter_mut() {
            *x = _mm_aesenc_si128(*x, *k);
        }
    }
    for (x, v) in b.iter().zip(s.iter_mut()) {
        *v = _mm_aesenclast_si128(*x, rk[rounds]);
    }
}

/// GHASH blocks that are waiting to be multiplied in as one group.
///
/// Blocks are held byte-reversed. A full group of eight is folded in with one
/// reduction; [`Pending::flush`] folds in however many there are, with the
/// powers that make the result the same as eight serial steps.
struct Pending {
    y: __m128i,
    buf: [__m128i; 8],
    n: usize,
}

impl Pending {
    #[inline]
    #[target_feature(enable = "sse2")]
    fn new() -> Pending {
        Pending {
            y: _mm_setzero_si128(),
            buf: [_mm_setzero_si128(); 8],
            n: 0,
        }
    }

    /// Queue one byte-reversed block.
    #[inline]
    #[target_feature(enable = "pclmulqdq,ssse3")]
    fn push(&mut self, hk: &HashKey, x: __m128i) {
        self.buf[self.n] = x;
        self.n += 1;
        if self.n == self.buf.len() {
            self.flush(hk);
        }
    }

    /// Queue `bytes`, zero-padding a final partial block.
    #[inline]
    #[target_feature(enable = "pclmulqdq,ssse3")]
    fn push_padded(&mut self, hk: &HashKey, bytes: &[u8]) {
        let mask = bswap();
        let mut whole = bytes.chunks_exact(BLOCK);
        for b in &mut whole {
            // SAFETY: `b` is exactly 16 bytes; the load is unaligned.
            let x = unsafe { _mm_loadu_si128(b.as_ptr() as *const __m128i) };
            self.push(hk, _mm_shuffle_epi8(x, mask));
        }
        let rest = whole.remainder();
        if !rest.is_empty() {
            let mut last = [0u8; BLOCK];
            last[..rest.len()].copy_from_slice(rest);
            // SAFETY: `last` is 16 bytes; the load is unaligned.
            let x = unsafe { _mm_loadu_si128(last.as_ptr() as *const __m128i) };
            self.push(hk, _mm_shuffle_epi8(x, mask));
        }
    }

    /// Multiply everything queued into `y`: block `j` of `n` takes `H^(n-j)`.
    #[inline]
    #[target_feature(enable = "pclmulqdq,ssse3")]
    fn flush(&mut self, hk: &HashKey) {
        let n = self.n;
        if n == 0 {
            return;
        }
        let (mut lo, mut mid, mut hi) = (
            _mm_setzero_si128(),
            _mm_setzero_si128(),
            _mm_setzero_si128(),
        );
        for j in 0..n {
            let mut x = self.buf[j];
            if j == 0 {
                x = _mm_xor_si128(x, self.y);
            }
            let (l, m, u) = product(x, hk.power(EAGER - n + j));
            lo = _mm_xor_si128(lo, l);
            mid = _mm_xor_si128(mid, m);
            hi = _mm_xor_si128(hi, u);
        }
        self.y = reduce(lo, mid, hi);
        self.n = 0;
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        // `y` is the running GHASH value, from which `H` can be solved for
        // given the ciphertext; `gcm::Ghash` wipes its accumulator the same
        // way.
        wipe(core::slice::from_mut(&mut self.y));
        wipe(&mut self.buf);
    }
}

/// Overwrite `regs` with zeros through volatile stores, which the compiler
/// may not elide as dead.
#[inline]
fn wipe(regs: &mut [__m128i]) {
    for r in regs.iter_mut() {
        // SAFETY: `r` is a valid, aligned, exclusive reference, and the
        // all-zero bit pattern is a valid `__m128i`.
        unsafe { core::ptr::write_volatile(r, core::mem::zeroed()) };
    }
}

/// The message tail (under eight blocks), the length block, and the tag.
///
/// Without a bulk part (`ekj0` is `None`), the tail's counter blocks and `J0`
/// go through AES as one batch, so a short message pays AES latency once.
/// After one, `E_K(J0)` was computed before the bulk loop, where its latency
/// hid behind the loop's, and only the tail's blocks are left. The tail, the
/// length block and anything still queued are reduced together.
#[inline]
#[target_feature(enable = "aes,pclmulqdq,ssse3")]
#[allow(clippy::too_many_arguments)]
fn finish(
    rk: &[__m128i; 15],
    rounds: usize,
    hk: &HashKey,
    g: &mut Pending,
    ctr: &mut Counter,
    j0: &[u8; BLOCK],
    ekj0: Option<__m128i>,
    tail: &mut [u8],
    aad_len: usize,
    data_len: usize,
    encrypting: bool,
) -> [u8; BLOCK] {
    debug_assert!(tail.len() < NARROW);
    let mask = bswap();
    let blocks = tail.len().div_ceil(BLOCK);

    // Slot 0 is `E_K(J0)`, for the tag; slots 1..=blocks are the tail's
    // keystream.
    let mut s = [_mm_setzero_si128(); 9];
    for slot in s[1..=blocks].iter_mut() {
        *slot = ctr.next();
    }
    let (batch, n) = match ekj0 {
        Some(e) => {
            s[0] = e;
            (&mut s[1..], blocks)
        }
        None => {
            s[0] = load(j0);
            (&mut s[..], blocks + 1)
        }
    };
    // A fixed count for each length, so the batch is held in registers
    // through the rounds rather than stored and reloaded at each one.
    match n {
        0 => {}
        1 => aes_batch::<1>(rk, rounds, batch),
        2 => aes_batch::<2>(rk, rounds, batch),
        3 => aes_batch::<3>(rk, rounds, batch),
        4 => aes_batch::<4>(rk, rounds, batch),
        5 => aes_batch::<5>(rk, rounds, batch),
        6 => aes_batch::<6>(rk, rounds, batch),
        7 => aes_batch::<7>(rk, rounds, batch),
        8 => aes_batch::<8>(rk, rounds, batch),
        _ => aes_batch::<9>(rk, rounds, batch),
    }

    let mut whole = tail.chunks_exact_mut(BLOCK);
    let mut i = 1;
    for b in &mut whole {
        let p = b.as_mut_ptr();
        // SAFETY: `b` is exactly 16 bytes; the load and store are unaligned.
        let input = unsafe { _mm_loadu_si128(p as *const __m128i) };
        let output = _mm_xor_si128(input, s[i]);
        // SAFETY: as above.
        unsafe { _mm_storeu_si128(p as *mut __m128i, output) };
        let ct = if encrypting { output } else { input };
        g.push(hk, _mm_shuffle_epi8(ct, mask));
        i += 1;
    }
    let rest = whole.into_remainder();
    if !rest.is_empty() {
        // Through a zeroed buffer, so GHASH sees the ciphertext padded with
        // zeros and not with keystream.
        let mut buf = [0u8; BLOCK];
        buf[..rest.len()].copy_from_slice(rest);
        // SAFETY: `buf` is 16 bytes; the loads and stores are unaligned.
        let input = unsafe { _mm_loadu_si128(buf.as_ptr() as *const __m128i) };
        let output = _mm_xor_si128(input, s[i]);
        // SAFETY: as above.
        unsafe { _mm_storeu_si128(buf.as_mut_ptr() as *mut __m128i, output) };
        rest.copy_from_slice(&buf[..rest.len()]);
        let ct = if encrypting {
            buf[rest.len()..].fill(0);
            // SAFETY: `buf` is 16 bytes; the load is unaligned.
            unsafe { _mm_loadu_si128(buf.as_ptr() as *const __m128i) }
        } else {
            // The ciphertext, as it was loaded: already zero-padded.
            input
        };
        g.push(hk, _mm_shuffle_epi8(ct, mask));
        buf.zeroize();
    }

    // The length block, already byte-reversed: the reversal of
    // `be64(aad bits) || be64(data bits)` is `le64(data bits)` in the low
    // half and `le64(aad bits)` in the high half.
    let len_block = _mm_set_epi64x(
        (aad_len as u64).wrapping_mul(8) as i64,
        (data_len as u64).wrapping_mul(8) as i64,
    );
    g.push(hk, len_block);
    g.flush(hk);

    let tag = _mm_xor_si128(_mm_shuffle_epi8(g.y, mask), s[0]);
    // `E_K(J0)` and the tail's keystream; `gcm_core` wipes the former too.
    wipe(&mut s);
    let mut out = [0u8; BLOCK];
    // SAFETY: `out` is 16 bytes; the store is unaligned.
    unsafe { _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, tag) };
    out
}

// ---------------------------------------------------------------------------
// The narrow kernel: AES-NI and PCLMULQDQ, eight blocks per iteration.

/// The state the assembly loops read and write: the accumulator `Y`
/// (byte-reversed), then the counter in [`Counter`]'s form.
struct State([u8; 2 * BLOCK]);

impl State {
    #[inline]
    #[target_feature(enable = "sse2")]
    fn new(y: __m128i, ctr: &Counter) -> State {
        let mut s = State([0u8; 2 * BLOCK]);
        // SAFETY: `s.0` is 32 bytes; the stores are unaligned.
        unsafe {
            _mm_storeu_si128(s.0.as_mut_ptr() as *mut __m128i, y);
            _mm_storeu_si128(s.0.as_mut_ptr().add(BLOCK) as *mut __m128i, ctr.0);
        }
        s
    }

    /// `Y` back out, and the counter into `ctr`.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn finish(&self, ctr: &mut Counter) -> __m128i {
        // SAFETY: `self.0` is 32 bytes; the loads are unaligned.
        unsafe {
            ctr.0 = _mm_loadu_si128(self.0.as_ptr().add(BLOCK) as *const __m128i);
            _mm_loadu_si128(self.0.as_ptr() as *const __m128i)
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        // `Y`, as `Pending` wipes it.
        self.0.zeroize();
    }
}

/// Counter mode and GHASH over whole 128-byte groups, stitched: see
/// [`crate::gcm_x86_asm`] for the loops.
#[target_feature(enable = "aes,pclmulqdq,ssse3")]
fn bulk_narrow(
    rk: &[__m128i; 15],
    rounds: usize,
    hk: &HashKey,
    ctr: &mut Counter,
    data: &mut [u8],
    y: __m128i,
    encrypting: bool,
) -> __m128i {
    debug_assert_eq!(data.len() % NARROW, 0);
    let groups = data.len() / NARROW;
    if groups == 0 {
        return y;
    }
    let rk = rk.as_ptr() as *const u8;
    let mut st = State::new(y, ctr);
    let p = data.as_mut_ptr();
    // SAFETY: `HashKey::new`'s contract: AES-NI, PCLMULQDQ and SSSE3. `p`
    // is `groups * 128` bytes with `groups > 0`; `rk` is an AES-NI schedule
    // of `rounds` rounds, `__m128i`-aligned.
    unsafe {
        match rounds {
            10 => narrow_groups::<10>(p, groups, rk, hk, &mut st, encrypting),
            12 => narrow_groups::<12>(p, groups, rk, hk, &mut st, encrypting),
            _ => narrow_groups::<14>(p, groups, rk, hk, &mut st, encrypting),
        }
    }
    st.finish(ctr)
}

/// Sealing two groups or more, one call: the first encrypted alone, the
/// stitched loop, the last hashed alone. One group, encrypted and then
/// hashed. Opening, one call, every group stitched to itself.
///
/// # Safety
///
/// As [`bulk_narrow`] establishes: the features, `p` and `rk`.
#[inline]
unsafe fn narrow_groups<const R: usize>(
    p: *mut u8,
    groups: usize,
    rk: *const u8,
    hk: &HashKey,
    st: &mut State,
    encrypting: bool,
) {
    use crate::gcm_x86_asm::{x8_aes, x8_ghash, x8_open, x8_seal};
    let s = st.0.as_mut_ptr();
    let (pw, pk) = hk.last_powers(8);
    // SAFETY: the caller's: `groups * 128` bytes at `p`, `groups > 0`; `pw`
    // and `pk` are the eight aligned powers each function names.
    unsafe {
        if !encrypting {
            x8_open::<R>(p, groups, rk, pw, pk, s);
        } else if groups > 1 {
            x8_seal::<R>(p, groups - 1, rk, pw, pk, s);
        } else {
            x8_aes::<R>(p, rk, s);
            x8_ghash(p, pw, pk, s);
        }
    }
}

#[target_feature(enable = "aes,pclmulqdq,ssse3")]
fn run_narrow(
    rk: &[__m128i; 15],
    rounds: usize,
    hk: &HashKey,
    j0: &[u8; BLOCK],
    aad: &[u8],
    data: &mut [u8],
    encrypting: bool,
) -> [u8; BLOCK] {
    let mut g = Pending::new();
    g.push_padded(hk, aad);
    let mut ctr = Counter::after(load(j0));
    let data_len = data.len();
    let whole = data_len - data_len % NARROW;
    let (body, tail) = data.split_at_mut(whole);
    let mut ekj0 = None;
    if !body.is_empty() {
        // `E_K(J0)` first, so its latency overlaps the loop's.
        ekj0 = Some(aes1(rk, rounds, load(j0)));
        // The bulk loop takes `y` reduced. Without one, the AAD stays queued
        // and shares the tail's reduction.
        g.flush(hk);
        g.y = bulk_narrow(rk, rounds, hk, &mut ctr, body, g.y, encrypting);
    }
    finish(
        rk,
        rounds,
        hk,
        &mut g,
        &mut ctr,
        j0,
        ekj0,
        tail,
        aad.len(),
        data_len,
        encrypting,
    )
}

/// What [`run_narrow`] does with no bulk part, at a fixed 13 bytes of AAD and
/// 31 of data, for `ct_probes`: the path a short message takes and every
/// message's tail, a partial block included. Written out so that the lengths
/// and the round count are constants when [`finish`] inlines. Not API; a test
/// in `ct_probes` compares it with [`seal_or_open`].
///
/// # Safety
///
/// The CPU must have AES-NI, `PCLMULQDQ` and SSSE3.
#[cfg(all(feature = "ct-probes", not(ic_approved_only)))]
#[target_feature(enable = "aes,pclmulqdq,ssse3")]
#[inline]
pub(crate) unsafe fn probe_short(
    rk: &[__m128i; 15],
    rounds: usize,
    hk: &HashKey,
    j0: &[u8; BLOCK],
    aad: &[u8; 13],
    data: &mut [u8; 31],
    encrypting: bool,
) -> [u8; BLOCK] {
    let mut g = Pending::new();
    g.push_padded(hk, aad);
    let mut ctr = Counter::after(load(j0));
    finish(
        rk, rounds, hk, &mut g, &mut ctr, j0, None, data, 13, 31, encrypting,
    )
}

// ---------------------------------------------------------------------------
// The wide kernel: VAES and VPCLMULQDQ on ymm registers, sixteen blocks per
// iteration.

/// [`bulk_narrow`], sixteen blocks at a time.
#[target_feature(enable = "aes,pclmulqdq,ssse3")]
#[allow(clippy::too_many_arguments)]
fn bulk_wide(
    _w: Wide,
    rk: &[__m128i; 15],
    rounds: usize,
    hk: &HashKey,
    ctr: &mut Counter,
    data: &mut [u8],
    y: __m128i,
    encrypting: bool,
) -> __m128i {
    debug_assert_eq!(data.len() % WIDE, 0);
    let groups = data.len() / WIDE;
    if groups == 0 {
        return y;
    }
    let rk = rk.as_ptr() as *const u8;
    let mut st = State::new(y, ctr);
    let p = data.as_mut_ptr();
    // SAFETY: `_w` proves AVX2, VAES and VPCLMULQDQ. `p` is `groups * 256`
    // bytes with `groups > 0`; `rk` is an AES-NI schedule of `rounds`
    // rounds.
    unsafe {
        match rounds {
            10 => wide_groups::<10>(p, groups, rk, hk, &mut st, encrypting),
            12 => wide_groups::<12>(p, groups, rk, hk, &mut st, encrypting),
            _ => wide_groups::<14>(p, groups, rk, hk, &mut st, encrypting),
        }
    }
    st.finish(ctr)
}

/// [`narrow_groups`], sixteen blocks a group.
///
/// # Safety
///
/// As [`bulk_wide`] establishes.
#[inline]
unsafe fn wide_groups<const R: usize>(
    p: *mut u8,
    groups: usize,
    rk: *const u8,
    hk: &HashKey,
    st: &mut State,
    encrypting: bool,
) {
    use crate::gcm_x86_asm::{y16_aes, y16_ghash, y16_open, y16_seal};
    let s = st.0.as_mut_ptr();
    let (pw, pk) = hk.last_powers(16);
    // SAFETY: as in `narrow_groups`, with `groups * 256` bytes and sixteen
    // powers.
    unsafe {
        if !encrypting {
            y16_open::<R>(p, groups, rk, pw, pk, s);
        } else if groups > 1 {
            y16_seal::<R>(p, groups - 1, rk, pw, pk, s);
        } else {
            y16_aes::<R>(p, rk, s);
            y16_ghash(p, pw, pk, s);
        }
    }
}

/// Which wide bulk loop [`run_wide`] uses, with its proof.
#[derive(Clone, Copy)]
enum Bulk {
    Ymm(Wide),
    Zmm(Wide512),
}

#[target_feature(enable = "avx2,aes,pclmulqdq,ssse3")]
#[allow(clippy::too_many_arguments)]
fn run_wide(
    bulk: Bulk,
    rk: &[__m128i; 15],
    rounds: usize,
    hk: &HashKey,
    j0: &[u8; BLOCK],
    aad: &[u8],
    data: &mut [u8],
    encrypting: bool,
) -> [u8; BLOCK] {
    let data_len = data.len();
    // Which loops this message runs, and any powers they need filled, first:
    // before anything of the nonce or the message is in a register for a
    // fill's frame to save. Without `H^9..H^16` (another thread is filling
    // them) the eight-block loop takes the whole body.
    let sixteen = data_len >= WIDE && hk.sixteen();
    let thirty_two =
        sixteen && matches!(bulk, Bulk::Zmm(_)) && data_len >= WIDE32 && hk.thirty_two(data_len);
    let mut g = Pending::new();
    g.push_padded(hk, aad);
    let mut ctr = Counter::after(load(j0));
    let wide = if sixteen {
        data_len - data_len % WIDE
    } else {
        0
    };
    let (body, rest) = data.split_at_mut(wide);
    let narrow = rest.len() - rest.len() % NARROW;
    let (mid, tail) = rest.split_at_mut(narrow);
    let mut ekj0 = None;
    if !body.is_empty() || !mid.is_empty() {
        // As in `run_narrow`: `E_K(J0)` first, and only a bulk loop needs `y`
        // reduced first.
        ekj0 = Some(aes1(rk, rounds, load(j0)));
        g.flush(hk);
    }
    if !body.is_empty() {
        g.y = match bulk {
            Bulk::Ymm(w) => bulk_wide(w, rk, rounds, hk, &mut ctr, body, g.y, encrypting),
            Bulk::Zmm(w) => bulk_zmm(
                w, rk, rounds, hk, &mut ctr, body, g.y, encrypting, thirty_two,
            ),
        };
    }
    if !mid.is_empty() {
        g.y = bulk_narrow(rk, rounds, hk, &mut ctr, mid, g.y, encrypting);
    }
    finish(
        rk,
        rounds,
        hk,
        &mut g,
        &mut ctr,
        j0,
        ekj0,
        tail,
        aad.len(),
        data_len,
        encrypting,
    )
}

/// [`bulk_narrow`], thirty-two blocks at a time in 512-bit registers where
/// `thirty_two` allows (`HashKey::thirty_two` returned true), then sixteen
/// for what is left.
#[target_feature(enable = "sse2")]
#[allow(clippy::too_many_arguments)]
fn bulk_zmm(
    _w: Wide512,
    rk: &[__m128i; 15],
    rounds: usize,
    hk: &HashKey,
    ctr: &mut Counter,
    data: &mut [u8],
    y: __m128i,
    encrypting: bool,
    thirty_two: bool,
) -> __m128i {
    debug_assert_eq!(data.len() % WIDE, 0);
    if data.is_empty() {
        return y;
    }
    let mut state = [0u8; 32];
    // SAFETY: `state` is 32 bytes; the stores are unaligned.
    unsafe {
        _mm_storeu_si128(state.as_mut_ptr() as *mut __m128i, y);
        _mm_storeu_si128(state.as_mut_ptr().add(BLOCK) as *mut __m128i, ctr.0);
    }
    let rk_ptr = rk.as_ptr() as *const u8;
    let rk_last = rk[rounds..].as_ptr() as *const u8;
    let st = state.as_mut_ptr();

    // Thirty-two blocks at a time only where the key has its thirty-two
    // powers (`HashKey::thirty_two`, asked in `run_wide`).
    let big = if thirty_two { data.len() / WIDE32 } else { 0 };
    let (head, rest) = data.split_at_mut(big * WIDE32);
    if big > 0 {
        // All 32 powers.
        let (pw, pk) = hk.last_powers(NPOW);
        // SAFETY: `_w` proves the features; `head` is `big * 512` bytes with
        // `big > 0`; `rk`, `rk_last` and `rounds` come from one AES-NI
        // schedule; `pw` and `pk` are 512 bytes each and `st` 32.
        unsafe {
            if encrypting {
                crate::gcm_x86_asm::zmm32_groups::<true>(
                    head.as_mut_ptr(),
                    big,
                    rk_ptr,
                    rk_last,
                    rounds,
                    pw,
                    pk,
                    st,
                );
            } else {
                crate::gcm_x86_asm::zmm32_groups::<false>(
                    head.as_mut_ptr(),
                    big,
                    rk_ptr,
                    rk_last,
                    rounds,
                    pw,
                    pk,
                    st,
                );
            }
        }
    }
    let small = rest.len() / WIDE;
    if small > 0 {
        // The last sixteen powers, H^16..H^1.
        let (pw, pk) = hk.last_powers(16);
        // SAFETY: as above, with `rest` `small * 256` bytes, `small > 0`, and
        // `pw` and `pk` 256 bytes each.
        unsafe {
            if encrypting {
                crate::gcm_x86_asm::zmm_groups::<true>(
                    rest.as_mut_ptr(),
                    small,
                    rk_ptr,
                    rk_last,
                    rounds,
                    pw,
                    pk,
                    st,
                );
            } else {
                crate::gcm_x86_asm::zmm_groups::<false>(
                    rest.as_mut_ptr(),
                    small,
                    rk_ptr,
                    rk_last,
                    rounds,
                    pw,
                    pk,
                    st,
                );
            }
        }
    }
    // SAFETY: `state` is 32 bytes; the loads are unaligned.
    let (y, c) = unsafe {
        (
            _mm_loadu_si128(state.as_ptr() as *const __m128i),
            _mm_loadu_si128(state.as_ptr().add(BLOCK) as *const __m128i),
        )
    };
    state.zeroize();
    ctr.0 = c;
    y
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::x86::Keys;
    use crate::gcm::portable_ghash_mul;
    use ic_core::traits::BlockCipher;

    /// Every entry of the table the doublings build, eager tier and lazy
    /// ones, is the power of `H` that multiplying by `H` again and again, in
    /// the portable field arithmetic, reaches; and `twisted` and `kara` are
    /// derived from it. Over many keys, so that `H` is not one lucky value.
    #[test]
    fn the_power_tree_matches_the_chain() {
        if !(std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("ssse3"))
        {
            return;
        }
        for seed in 0u32..64 {
            let key: [u8; 32] = core::array::from_fn(|i| {
                (seed.wrapping_mul(0x9e37_79b9) >> (i % 4 * 8)) as u8 ^ (i as u8).wrapping_mul(29)
            });
            let cipher = crate::aes::Aes256::new(&key).unwrap();
            let Some(keys) = cipher.aesni_keys() else {
                return;
            };
            let (rk, rounds) = keys.enc_round_keys();
            // SAFETY: AES-NI, PCLMULQDQ and SSSE3 were detected above.
            let hk = unsafe { HashKey::new(rk, rounds, Kernel::Clmul8) };
            assert_eq!(hk.tier_states(), [EMPTY, EMPTY]);
            let mut h = [0u8; BLOCK];
            cipher.encrypt_block(&mut h).unwrap();
            assert_eq!(hk.h, h);
            let tables = hk.all_tables();
            assert_eq!(hk.tier_states(), [FULL, FULL]);
            let mut want = h;
            for i in (0..NPOW).rev() {
                let mut want_rev = want;
                want_rev.reverse();
                if i >= NPOW - EAGER {
                    let pidx = i - (NPOW - EAGER);
                    let mut got = tables.powers[pidx];
                    got.reverse();
                    assert_eq!(got, want, "seed {seed}: H^{}", NPOW - i);
                }
                if i == NPOW - 2 * EAGER {
                    let mut got = tables.h16;
                    got.reverse();
                    assert_eq!(got, want, "seed {seed}: H^16");
                }
                // SAFETY: SSE2 is part of x86-64.
                let (t, k) = unsafe {
                    let p = _mm_loadu_si128(want_rev.as_ptr() as *const __m128i);
                    let t = twist(p);
                    (t, _mm_xor_si128(t, _mm_shuffle_epi32::<0x4e>(t)))
                };
                let (mut tb, mut kb) = ([0u8; BLOCK], [0u8; BLOCK]);
                // SAFETY: each destination is 16 bytes; the stores are unaligned.
                unsafe {
                    _mm_storeu_si128(tb.as_mut_ptr() as *mut __m128i, t);
                    _mm_storeu_si128(kb.as_mut_ptr() as *mut __m128i, k);
                }
                assert_eq!(tables.twisted[i], tb, "seed {seed}: twisted H^{}", NPOW - i);
                assert_eq!(tables.kara[i], kb, "seed {seed}: kara H^{}", NPOW - i);
                portable_ghash_mul(&mut want, &h);
            }
        }
    }

    /// The keys every available kernel would use, for `key`.
    fn hash_keys(keys: &Keys) -> std::vec::Vec<HashKey> {
        let (rk, rounds) = keys.enc_round_keys();
        let mut out = std::vec::Vec::new();
        for kernel in [Kernel::Clmul8, Kernel::Vaes256, Kernel::Vaes512] {
            // SAFETY: the callers detected AES-NI, PCLMULQDQ and SSSE3, and
            // `new` grants a wide kernel only where its own detection does.
            let hk = unsafe { HashKey::new(rk, rounds, kernel) };
            if hk.kernel() == kernel {
                out.push(hk);
            }
        }
        out
    }

    fn have_narrow() -> bool {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("ssse3")
    }

    /// Every entry written for a key filled from `from..NPOW`, read through raw
    /// pointers: `H`, `powers[0..EAGER]`, `h16` (if `from < NPOW - EAGER`), and
    /// `twisted`/`kara` at `from..NPOW`.
    fn filled_entries(hk: &HashKey, from: usize) -> std::vec::Vec<[u8; BLOCK]> {
        let t = hk.tables();
        let mut out = std::vec![hk.h];
        // SAFETY: the callers read only entries that were written: filled,
        // painted, or wiped; no other thread writes them meanwhile.
        unsafe {
            for idx in 0..EAGER {
                out.push(core::ptr::read(core::ptr::addr_of!((*t).powers[idx])));
            }
            if from < NPOW - EAGER {
                out.push(core::ptr::read(core::ptr::addr_of!((*t).h16)));
            }
            for i in from..NPOW {
                out.push(core::ptr::read(core::ptr::addr_of!((*t).twisted[i])));
                out.push(core::ptr::read(core::ptr::addr_of!((*t).kara[i])));
            }
        }
        out
    }

    /// Entries `0..until` of `twisted` and `kara` (unfilled tiers), plus `h16`
    /// when `until == NPOW - EAGER`.
    fn unfilled_entries(hk: &HashKey, until: usize) -> std::vec::Vec<[u8; BLOCK]> {
        let t = hk.tables();
        let mut out = std::vec::Vec::new();
        // SAFETY: the caller painted the whole `Tables` before calling this;
        // no other thread writes them meanwhile.
        unsafe {
            for i in 0..until {
                out.push(core::ptr::read(core::ptr::addr_of!((*t).twisted[i])));
                out.push(core::ptr::read(core::ptr::addr_of!((*t).kara[i])));
            }
            if until == NPOW - EAGER {
                out.push(core::ptr::read(core::ptr::addr_of!((*t).h16)));
            }
        }
        out
    }

    /// A key whose lazy tiers another thread filled is wiped whole by its
    /// drop on this one: the release store that published each tier is
    /// what `Drop`'s `&mut` access sees, through the join.
    #[test]
    fn a_key_filled_on_another_thread_is_wiped_by_its_drop() {
        if !have_narrow() {
            return;
        }
        let cipher = crate::aes::Aes256::new(&[0x77u8; 32]).unwrap();
        let Some(keys) = cipher.aesni_keys() else {
            return;
        };
        let (rk, rounds) = keys.enc_round_keys();
        // SAFETY: as `have_narrow` found.
        let hk = unsafe { HashKey::new_painted(rk, rounds, Kernel::Clmul8, 0xa5) };
        std::thread::scope(|s| {
            s.spawn(|| assert!(hk.ensure(0) && hk.ensure(1)));
        });
        assert_eq!(hk.tier_states(), [FULL, FULL]);
        let mut hk = core::mem::ManuallyDrop::new(hk);
        assert!(filled_entries(&hk, 0)
            .iter()
            .all(|e| e.iter().any(|&b| b != 0)));
        // SAFETY: dropped exactly once, here; only its plain fields are
        // read afterwards, which the drop leaves in place.
        unsafe { core::mem::ManuallyDrop::drop(&mut hk) };
        assert!(
            filled_entries(&hk, 0).iter().all(|e| *e == [0u8; BLOCK]),
            "an entry filled on another thread survived the drop"
        );
    }

    /// A wanted tier (`H^17..H^32` only wanted, never filled) is never
    /// written, and dropping wipes only `H` and the powers that were filled.
    #[test]
    fn a_wanted_tier_is_never_written() {
        if !have_narrow() {
            return;
        }
        let cipher = crate::aes::Aes256::new(&[0x78u8; 32]).unwrap();
        let Some(keys) = cipher.aesni_keys() else {
            return;
        };
        let (rk, rounds) = keys.enc_round_keys();

        // Case 1: only eager tier filled (tiers 0 and 1 empty, h16 untouched).
        // SAFETY: as `have_narrow` found.
        let hk0 = unsafe { HashKey::new_painted(rk, rounds, Kernel::Clmul8, 0xa5) };
        assert_eq!(hk0.tier_states(), [EMPTY, EMPTY]);
        let mut hk0 = core::mem::ManuallyDrop::new(hk0);
        // SAFETY: dropped exactly once, here.
        unsafe { core::mem::ManuallyDrop::drop(&mut hk0) };
        assert!(
            filled_entries(&hk0, NPOW - EAGER)
                .iter()
                .all(|e| *e == [0u8; BLOCK]),
            "an eager entry survived the drop"
        );
        assert!(
            unfilled_entries(&hk0, NPOW - EAGER)
                .iter()
                .all(|e| *e == [0xa5u8; BLOCK]),
            "an unfilled tier (including h16) was written when only eager powers were filled"
        );

        // Case 2: tier 0 full, tier 1 only wanted.
        // SAFETY: as `have_narrow` found.
        let hk = unsafe { HashKey::new_painted(rk, rounds, Kernel::Clmul8, 0xa5) };
        std::thread::scope(|s| {
            s.spawn(|| assert!(hk.sixteen() && !hk.thirty_two(512)));
        });
        assert_eq!(hk.tier_states(), [FULL, WANTED]);
        let mut hk = core::mem::ManuallyDrop::new(hk);
        // SAFETY: dropped exactly once, here, as above.
        unsafe { core::mem::ManuallyDrop::drop(&mut hk) };
        assert!(
            filled_entries(&hk, 2 * EAGER)
                .iter()
                .all(|e| *e == [0u8; BLOCK]),
            "a filled entry survived the drop"
        );
        assert!(
            unfilled_entries(&hk, 2 * EAGER)
                .iter()
                .all(|e| *e == [0xa5u8; BLOCK]),
            "tier 1 only wanted was written"
        );
    }

    /// The lazy tiers are filled by the messages that need them and no
    /// others: none by a message under 256 bytes; `H^9..H^16` by the first
    /// that reaches a sixteen-block loop; `H^17..H^32` marked `WANTED` by the
    /// first 512 B..<8 KiB message and filled by the second (or immediately
    /// by a single message of at least `FILL32_NOW` bytes). Neither tier is
    /// ever touched on `Clmul8`.
    #[test]
    fn tiers_are_filled_only_by_messages_that_need_them() {
        if !have_narrow() {
            return;
        }
        let cipher = crate::aes::Aes256::new(&[0x5au8; 32]).unwrap();
        let Some(keys) = cipher.aesni_keys() else {
            return;
        };
        let (rk, rounds) = keys.enc_round_keys();
        let j0 = [0x11u8; BLOCK];
        let seal = |hk: &HashKey, len: usize| {
            let mut m = std::vec![0x3cu8; len];
            // SAFETY: `hk` was made on this CPU from `keys`.
            unsafe { seal_or_open(rk, rounds, hk, &j0, b"aad", &mut m, true) };
        };
        for hk in hash_keys(keys) {
            let k = hk.kernel();
            assert_eq!(hk.tier_states(), [EMPTY, EMPTY], "{k:?}: new");
            for len in [0, 1, 64, 127, 128, 255] {
                seal(&hk, len);
            }
            assert_eq!(hk.tier_states(), [EMPTY, EMPTY], "{k:?}: under 256 bytes");
            seal(&hk, 256);
            let after_256 = match k {
                Kernel::Clmul8 => [EMPTY, EMPTY],
                _ => [FULL, EMPTY],
            };
            assert_eq!(hk.tier_states(), after_256, "{k:?}: 256 bytes");
            seal(&hk, 511);
            assert_eq!(hk.tier_states(), after_256, "{k:?}: 511 bytes");
            seal(&hk, 512);
            let after_512 = match k {
                Kernel::Vaes512 => [FULL, WANTED],
                _ => after_256,
            };
            assert_eq!(hk.tier_states(), after_512, "{k:?}: one of 512 bytes");
            seal(&hk, 4096);
            let after_two = match k {
                Kernel::Vaes512 => [FULL, FULL],
                _ => after_256,
            };
            assert_eq!(
                hk.tier_states(),
                after_two,
                "{k:?}: two of 512 bytes or more"
            );
        }
        for hk in hash_keys(keys) {
            let k = hk.kernel();
            seal(&hk, FILL32_NOW);
            let want = match k {
                Kernel::Clmul8 => [EMPTY, EMPTY],
                Kernel::Vaes256 => [FULL, EMPTY],
                Kernel::Vaes512 => [FULL, FULL],
            };
            assert_eq!(hk.tier_states(), want, "{k:?}: single FILL32_NOW message");
        }
    }

    /// Dropping a key wipes `H` and every power it had filled, at each of
    /// the three levels a key can reach.
    #[test]
    fn dropping_a_hash_key_wipes_every_power_it_filled() {
        if !have_narrow() {
            return;
        }
        let cipher = crate::aes::Aes256::new(&[0xc3u8; 32]).unwrap();
        let Some(keys) = cipher.aesni_keys() else {
            return;
        };
        let (rk, rounds) = keys.enc_round_keys();
        for n in [EAGER, 2 * EAGER, NPOW] {
            // SAFETY: as `have_narrow` found.
            let hk = unsafe { HashKey::new(rk, rounds, Kernel::Clmul8) };
            assert!(n <= EAGER || hk.ensure(0));
            assert!(n <= 2 * EAGER || hk.ensure(1));
            let mut hk = core::mem::ManuallyDrop::new(hk);
            let from = NPOW - n;
            let before = filled_entries(&hk, from);
            assert!(
                before.iter().all(|b| b.iter().any(|&x| x != 0)),
                "{n} powers: an entry was zero before the drop"
            );
            // SAFETY: dropped exactly once, here; only its plain fields are
            // read afterwards, which the drop leaves in place.
            unsafe { core::mem::ManuallyDrop::drop(&mut hk) };
            assert!(
                filled_entries(&hk, from).iter().all(|b| *b == [0u8; BLOCK]),
                "{n} powers: not wiped"
            );
        }
    }
}
