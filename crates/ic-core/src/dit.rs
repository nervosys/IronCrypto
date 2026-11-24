//! Arm's data-independent timing mode, `PSTATE.DIT`, held for a scope.
//!
//! With `PSTATE.DIT` set, Arm architecturally guarantees that the
//! instructions it lists as data-independent-time take a time that does not
//! depend on the values they operate on. Without it, it guarantees nothing of
//! the kind, whatever a given core happens to do. The ARMv8 backends (AES,
//! PMULL GHASH, SHA-2) take a [`Guard`] around their work so that, on a core
//! that implements FEAT_DIT, they run with the mode set.
//!
//! What this does not do: make code constant time. The guarantee covers only
//! the instructions Arm lists, and only their timing; branches and memory
//! addresses that depend on secrets are as visible as before, which is what
//! `scripts/check-ct.py` and IronProof check. Which instructions the list
//! includes is Arm's to say; docs/CONSTANT_TIME.md records what has and has
//! not been checked against Arm's text.
//!
//! On a core without FEAT_DIT, any access to `DIT` is UNDEFINED, so the guard
//! touches the register only after [`crate::cpu::has_dit`] has said the
//! feature is present, and otherwise does nothing. Off aarch64 it does nothing.
//!
//! The guard sets the mode only if it was clear, and on drop clears it again
//! only if it set it: a guard taken inside another, or by a caller that set
//! the mode itself, leaves the caller's state as it found it. The mode is part
//! of `PSTATE`, which an exception saves in `SPSR` (bit 24) and its return
//! restores, so an operating system keeps it per thread.
//!
//! Not done: a speculation barrier after setting the mode, which AWS-LC has
//! proposed for Apple cores. Nothing here has run on Arm hardware; the tests
//! run under QEMU (`scripts/test-aarch64.sh`), whose `-cpu max` implements
//! FEAT_DIT.

/// `PSTATE.DIT` held set for as long as the guard lives; see the module
/// documentation.
#[must_use = "the mode is restored when the guard drops, so an unbound guard restores it at once"]
#[derive(Debug)]
pub struct Guard {
    /// Whether this guard set the mode, and so must clear it.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    set: bool,
}

impl Guard {
    /// Set `PSTATE.DIT` if this core implements FEAT_DIT and the mode is
    /// clear. Total: never fails, never panics.
    #[inline]
    pub fn enter() -> Self {
        #[cfg(target_arch = "aarch64")]
        if crate::cpu::has_dit() && !arm::is_set() {
            arm::set();
            return Guard { set: true };
        }
        Guard { set: false }
    }

    /// Whether `PSTATE.DIT` is set on this thread now. `false` where the
    /// feature is absent, or off aarch64.
    #[inline]
    #[must_use]
    pub fn active() -> bool {
        #[cfg(target_arch = "aarch64")]
        if crate::cpu::has_dit() {
            return arm::is_set();
        }
        false
    }
}

impl Drop for Guard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        if self.set {
            arm::clear();
        }
    }
}

/// The register accesses. Each is reached only after `cpu::has_dit` returned
/// true, which is what makes it defined.
///
/// The register is named by its encoding, `S3_3_C4_C2_5` (op0 3, op1 3, CRn 4,
/// CRm 2, op2 5), not as `DIT`: the assembler accepts the name only where the
/// `dit` target feature is enabled for the function, and the encoding
/// everywhere. The mode is bit 24 of the value read or written.
///
/// None of the blocks is `nomem`, so each is a compiler barrier for memory:
/// the backends' loads of secret inputs cannot be moved above the write that
/// sets the mode, nor their stores of results below the write that clears it.
/// The backends are written with intrinsics, whose arithmetic on loaded values
/// is ordered after those loads by its data dependence.
#[cfg(target_arch = "aarch64")]
mod arm {
    use core::arch::asm;

    const DIT: u64 = 1 << 24;

    #[inline]
    pub(super) fn is_set() -> bool {
        let v: u64;
        // SAFETY: reached only when `cpu::has_dit()` is true, so FEAT_DIT is
        // implemented and the read is defined. It reads a register, touches
        // no memory and no stack, and leaves the flags alone.
        unsafe { asm!("mrs {v}, S3_3_C4_C2_5", v = out(reg) v, options(nostack, preserves_flags)) };
        v & DIT != 0
    }

    #[inline]
    pub(super) fn set() {
        // SAFETY: as for `is_set`; the write changes only PSTATE.DIT.
        unsafe {
            asm!("msr S3_3_C4_C2_5, {v}", v = in(reg) DIT, options(nostack, preserves_flags))
        };
    }

    #[inline]
    pub(super) fn clear() {
        // SAFETY: as for `set`.
        unsafe { asm!("msr S3_3_C4_C2_5, xzr", options(nostack, preserves_flags)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the feature is absent the guard is inert and says so; where it
    /// is present (on a core or emulator with FEAT_DIT) the mode is set inside
    /// the guard, nested guards keep it set, and the state before is restored
    /// after.
    #[test]
    fn the_guard_sets_and_restores_the_mode() {
        let before = Guard::active();
        {
            let _outer = Guard::enter();
            assert_eq!(Guard::active(), crate::cpu::has_dit());
            {
                let _inner = Guard::enter();
                assert_eq!(Guard::active(), crate::cpu::has_dit());
            }
            // The inner guard found the mode set and so leaves it set.
            assert_eq!(Guard::active(), crate::cpu::has_dit());
        }
        assert_eq!(Guard::active(), before);
    }

    /// Off aarch64 there is no such mode, and nothing may claim otherwise.
    #[test]
    #[cfg(not(target_arch = "aarch64"))]
    fn off_aarch64_there_is_no_mode() {
        assert!(!crate::cpu::has_dit());
        let g = Guard::enter();
        assert!(!g.set);
        assert!(!Guard::active());
    }
}
