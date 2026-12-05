//! A value barrier that keeps its value in a register: [`value_barrier`].

/// The types [`value_barrier`] takes: `u8`, `u16`, `u32`, `u64`, `i32` and
/// `i64`.
///
/// Sealed: the set is fixed by what fits one or two general registers on
/// every target this module covers.
pub trait ValueBarrier: sealed::Sealed {}

mod sealed {
    /// The barrier itself, out of reach of other crates.
    pub trait Sealed: Copy {
        /// `self`, through the barrier.
        fn barrier(self) -> Self;
    }
}

/// Returns `x` unchanged, with every fact the optimiser had about its value
/// removed, and without storing it to memory on the targets with a register
/// form.
///
/// The value passes through an empty inline-assembly block that takes it in a
/// general register and hands it back in the same register. The block executes no instruction, but the
/// optimiser cannot see that: it must treat the result as an arbitrary value
/// the block produced. So nothing it knew about the argument -- that it is
/// `0` or `-1`, that it is below some bound, that it equals some other value
/// -- carries over to the result, and code that uses the result cannot be
/// rewritten on that knowledge into a branch, a table index or a conditional
/// move chosen for it.
///
/// # Why not `core::hint::black_box`
///
/// `black_box` does the same job, and is what [`Choice`](super::Choice) used
/// until it moved to this barrier.
/// LLVM lowers it by storing the value to a stack slot and passing the slot's
/// address to an empty assembly block that may read and write all memory. The
/// store stays behind when the function returns: ML-DSA's rounding left the
/// four bytes of a secret-derived sign mask in the x86-64 red zone that way,
/// below the stack pointer, where nothing overwrote them (docs/CONSTANT_TIME.md,
/// "Register-only value barrier"). The block here is `nomem` and `nostack`: it
/// names a register and no memory, so the barrier itself causes no store.
///
/// It is deliberately not `pure`. A `pure` block may be merged with another
/// on the same input or hoisted out of a loop, which `black_box` never is;
/// without `pure` each call stays where it is written, as `black_box`'s does.
///
/// # What it guarantees
///
/// - The result equals the argument, for every value of every type it takes.
/// - At that point in the program the optimiser knows nothing about the
///   result's value or range: value-range and known-bits reasoning stop at
///   the barrier.
/// - On the targets listed below, the barrier writes nothing to memory.
///
/// # What it does not guarantee
///
/// - It does not stop the register allocator from spilling the value, or
///   something derived from it, to the stack elsewhere in the function under
///   register pressure. It removes one cause of a stack copy, the barrier's
///   own; whether the surrounding code keeps every secret in registers is a
///   property of that code, read from its compiled form.
/// - It hides nothing computed before the barrier. Reasoning on the argument
///   up to that point is unaffected; put the barrier where the range must be
///   lost.
/// - It is not a timing guarantee for the instructions that consume the
///   result.
/// - It cannot replace `black_box(&mut x)`, which is used to force a whole
///   buffer to memory; that is a different job.
///
/// # Targets
///
/// A register block on x86-64, x86, AArch64, 32-bit Arm (Thumb included) and
/// RISC-V (32 and 64). Each passes a pointer-sized word in the `reg` class, so `u8`, `u16`
/// and `u32` are widened to it and narrowed back; on the 32-bit targets a
/// `u64` is two words, each through its own block. Every other target -- the
/// WebAssembly ones among them -- and builds under Miri or Kani, which do not
/// run inline assembly, fall back to `black_box`, which may spill as above.
/// LoongArch and s390x also have stable `asm!`; they take the fallback until
/// the register form is checked there.
#[inline(always)]
#[must_use]
pub fn value_barrier<T: ValueBarrier>(x: T) -> T {
    sealed::Sealed::barrier(x)
}

/// One pointer-sized word through an empty register-only block.
#[cfg(all(
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv32",
        target_arch = "riscv64",
    ),
    not(miri),
    not(kani),
))]
#[inline(always)]
fn word(mut x: usize) -> usize {
    // SAFETY: the template is only a comment naming the operand, so the
    // block executes no instruction. It reads and writes the one register
    // it is given and nothing else: it touches no memory (`nomem`), pushes
    // nothing (`nostack`) and leaves the flags alone (`preserves_flags`).
    // Every listed architecture has stable `asm!`, a `reg` class that holds
    // a `usize`, and an assembler that accepts a `/* */` comment.
    unsafe {
        core::arch::asm!("/* {0} */", inout(reg) x, options(nomem, nostack, preserves_flags));
    }
    x
}

/// The fallback: `black_box`, which may store the value to the stack.
#[cfg(not(all(
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv32",
        target_arch = "riscv64",
    ),
    not(miri),
    not(kani),
)))]
#[inline(always)]
fn word(x: usize) -> usize {
    core::hint::black_box(x)
}

/// A `u64` as two 32-bit halves, each through `word`: the form the 32-bit
/// targets use, whose `reg` class holds 32 bits. Compiled everywhere so the
/// host's tests run it.
#[inline(always)]
#[cfg_attr(target_pointer_width = "64", allow(dead_code))]
fn split_u64(x: u64, word: fn(usize) -> usize) -> u64 {
    let lo = word(x as u32 as usize) as u32;
    let hi = word((x >> 32) as u32 as usize) as u32;
    (u64::from(hi) << 32) | u64::from(lo)
}

macro_rules! narrow {
    ($($t:ty),*) => {$(
        impl ValueBarrier for $t {}
        impl sealed::Sealed for $t {
            #[inline(always)]
            fn barrier(self) -> Self {
                // Every target here has at least 32-bit pointers, so the
                // word holds the value and narrowing gives it back.
                word(self as usize) as $t
            }
        }
    )*};
}
narrow!(u8, u16, u32);

impl ValueBarrier for u64 {}
impl sealed::Sealed for u64 {
    #[inline(always)]
    fn barrier(self) -> Self {
        #[cfg(target_pointer_width = "64")]
        {
            word(self as usize) as u64
        }
        #[cfg(not(target_pointer_width = "64"))]
        {
            split_u64(self, word)
        }
    }
}

impl ValueBarrier for i32 {}
impl sealed::Sealed for i32 {
    #[inline(always)]
    fn barrier(self) -> Self {
        (self as u32).barrier() as i32
    }
}

impl ValueBarrier for i64 {}
impl sealed::Sealed for i64 {
    #[inline(always)]
    fn barrier(self) -> Self {
        (self as u64).barrier() as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn via_black_box(x: usize) -> usize {
        core::hint::black_box(x)
    }

    const U64S: [u64; 9] = [
        0,
        1,
        0x7f,
        0x80,
        0xffff_ffff,
        0x1_0000_0000,
        0x8000_0000_0000_0000,
        0xa5a5_5a5a_0123_4567,
        u64::MAX,
    ];

    #[test]
    fn every_width_passes_through_unchanged() {
        for v in 0..=u8::MAX {
            assert_eq!(value_barrier(v), v);
        }
        for v in [0u16, 1, 0x7fff, 0x8000, 0xa55a, u16::MAX] {
            assert_eq!(value_barrier(v), v);
        }
        for v in [0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xdead_beef, u32::MAX] {
            assert_eq!(value_barrier(v), v);
        }
        for v in [0i32, 1, -1, i32::MIN, i32::MAX, 8_380_417, -8_380_417] {
            assert_eq!(value_barrier(v), v);
        }
        for v in U64S {
            assert_eq!(value_barrier(v), v);
            assert_eq!(value_barrier(v as i64), v as i64);
        }
        for v in [i64::MIN, i64::MAX, -1] {
            assert_eq!(value_barrier(v), v);
        }
    }

    #[test]
    fn a_sign_mask_through_it_is_all_or_nothing() {
        // The use ML-DSA's rounding makes of it.
        for v in [i32::MIN, -8_380_417, -1, 0, 1, 8_380_416, i32::MAX] {
            let m = value_barrier(value_barrier(v) >> 31);
            assert_eq!(m, if v < 0 { -1 } else { 0 });
        }
    }

    #[test]
    fn the_other_forms_pass_through_unchanged() {
        // The 32-bit targets' two-word `u64`, through this build's word and
        // through the fallback, and the fallback on its own: the forms the
        // host would otherwise not run.
        for v in U64S {
            assert_eq!(split_u64(v, word), v);
            assert_eq!(split_u64(v, via_black_box), v);
            assert_eq!(via_black_box(v as usize), v as usize);
        }
        for v in [0usize, 1, usize::MAX, usize::MAX >> 1] {
            assert_eq!(word(v), v);
        }
    }
}
