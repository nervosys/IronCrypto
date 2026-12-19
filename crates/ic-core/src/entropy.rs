//! Operating-system entropy acquisition.
//!
//! IronCrypto never uses raw OS bytes as key material directly. The OS
//! source is treated as the *entropy input* to an SP 800-90A DRBG
//! (`ic-drbg`), which is the construction FIPS 140-3 expects. This module only
//! has to deliver full-entropy bytes and fail loudly when it cannot.
//!
//! Backends, chosen at compile time, with no third-party dependencies:
//!
//! | target | mechanism |
//! |---|---|
//! | Windows | `BCryptGenRandom` with the system-preferred RNG |
//! | iOS, tvOS, watchOS, visionOS | `SecRandomCopyBytes` (Security.framework) |
//! | Android | the `getrandom(2)` system call; `/dev/urandom` where the kernel lacks it |
//! | other Unix, macOS | `/dev/urandom` |
//! | other / `no_std` | [`ErrorKind::EntropyFailure`][crate::ErrorKind::EntropyFailure] |
//!
//! On a platform with no backend, supply your own entropy through
//! [`Drbg::instantiate`][crate::traits::Drbg::instantiate].

use crate::{traits::RandomSource, Result};

/// The system entropy source.
///
/// ```no_run
/// use ic_core::{entropy::OsEntropy, traits::RandomSource};
/// let mut seed = [0u8; 48];
/// OsEntropy.fill(&mut seed).expect("OS entropy unavailable");
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct OsEntropy;

impl RandomSource for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        if crate::module::information_only() || crate::module::in_error_state() {
            crate::module::operational()?;
        }
        fill_impl(out)
    }
}

/// Fill `out` with bytes from the operating system entropy source.
pub fn fill(out: &mut [u8]) -> Result<()> {
    if crate::module::information_only() || crate::module::in_error_state() {
        crate::module::operational()?;
    }
    fill_impl(out)
}

#[cfg(all(feature = "std", windows))]
fn fill_impl(out: &mut [u8]) -> Result<()> {
    // CNG's system-preferred RNG. This is the same DRBG the Windows FIPS
    // validated module exposes, reached without a handle via
    // `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            hAlgorithm: *mut core::ffi::c_void,
            pbBuffer: *mut u8,
            cbBuffer: u32,
            dwFlags: u32,
        ) -> i32;
    }

    // `cbBuffer` is a u32, so large requests are issued in chunks.
    for chunk in out.chunks_mut(u32::MAX as usize) {
        if chunk.is_empty() {
            continue;
        }
        // SAFETY: `chunk` is a valid, uniquely-borrowed buffer of `len` bytes,
        // and a null algorithm handle is required by the flag we pass.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(crate::err!(EntropyFailure, "BCryptGenRandom"));
        }
    }
    Ok(())
}

// Apple's mobile systems: `SecRandomCopyBytes`, the interface Apple documents
// for them. An app there runs in a sandbox, and the device file is not what
// Apple promises; `getentropy` is in libSystem too, but has been treated as
// off-limits for App Store submissions, which is why the getrandom crate
// moved off it on iOS. macOS keeps `/dev/urandom`, below.
#[cfg(all(feature = "std", target_vendor = "apple", not(target_os = "macos")))]
fn fill_impl(out: &mut [u8]) -> Result<()> {
    #[link(name = "Security", kind = "framework")]
    extern "C" {
        // `int SecRandomCopyBytes(SecRandomRef rnd, size_t count, void *bytes)`;
        // a null `rnd` is `kSecRandomDefault`.
        fn SecRandomCopyBytes(
            rnd: *const core::ffi::c_void,
            count: usize,
            bytes: *mut core::ffi::c_void,
        ) -> i32;
    }

    if out.is_empty() {
        return Ok(());
    }
    // SAFETY: `out` is a valid, uniquely borrowed buffer of `out.len()` bytes,
    // and a null generator selects the default one.
    let status =
        unsafe { SecRandomCopyBytes(core::ptr::null(), out.len(), out.as_mut_ptr().cast()) };
    if status != 0 {
        return Err(crate::err!(EntropyFailure, "SecRandomCopyBytes"));
    }
    Ok(())
}

// Android: the `getrandom(2)` system call, which blocks until the kernel's
// pool is initialised and needs no file descriptor. Called through
// `syscall(2)` rather than bionic's `getrandom` wrapper, which exists only
// from API level 28; the call itself is in every kernel from 3.17. Where it is
// absent (ENOSYS) or refused by a seccomp policy (EPERM), the device file.
#[cfg(all(feature = "std", target_os = "android"))]
fn fill_impl(out: &mut [u8]) -> Result<()> {
    if android::getrandom(out)? {
        return Ok(());
    }
    urandom(out)
}

#[cfg(all(feature = "std", target_os = "android"))]
mod android {
    use crate::Result;

    // `__NR_getrandom` in each architecture's unistd.h.
    #[cfg(target_arch = "aarch64")]
    const SYS_GETRANDOM: core::ffi::c_long = 278;
    #[cfg(target_arch = "x86_64")]
    const SYS_GETRANDOM: core::ffi::c_long = 318;
    #[cfg(target_arch = "arm")]
    const SYS_GETRANDOM: core::ffi::c_long = 384;
    #[cfg(target_arch = "x86")]
    const SYS_GETRANDOM: core::ffi::c_long = 355;
    #[cfg(target_arch = "riscv64")]
    const SYS_GETRANDOM: core::ffi::c_long = 278;

    // The same values on every Linux architecture.
    const EPERM: i32 = 1;
    const EINTR: i32 = 4;
    const ENOSYS: i32 = 38;

    extern "C" {
        fn syscall(number: core::ffi::c_long, ...) -> core::ffi::c_long;
    }

    /// Fill `out` from the system call. `Ok(false)` if the kernel has no such
    /// call or a policy forbids it, and nothing has been written; any other
    /// failure is an error.
    pub(super) fn getrandom(out: &mut [u8]) -> Result<bool> {
        let mut filled = 0;
        while filled < out.len() {
            let rest = &mut out[filled..];
            // SAFETY: `rest` is a valid, uniquely borrowed buffer of
            // `rest.len()` bytes; flags 0 asks for the blocking pool, and the
            // kernel writes at most that many bytes.
            let n = unsafe { syscall(SYS_GETRANDOM, rest.as_mut_ptr(), rest.len(), 0u32) };
            if n > 0 {
                // At most `rest.len()`, so the sum stays within `out`.
                filled += (n as usize).min(rest.len());
                continue;
            }
            match std::io::Error::last_os_error().raw_os_error() {
                Some(EINTR) => continue,
                Some(ENOSYS) | Some(EPERM) if filled == 0 => return Ok(false),
                _ => return Err(crate::err!(EntropyFailure, "getrandom")),
            }
        }
        Ok(true)
    }
}

#[cfg(all(
    feature = "std",
    unix,
    not(all(target_vendor = "apple", not(target_os = "macos")))
))]
fn urandom(out: &mut [u8]) -> Result<()> {
    use std::io::Read;

    if out.is_empty() {
        return Ok(());
    }
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|_| crate::err!(EntropyFailure, "/dev/urandom open"))?;
    f.read_exact(out)
        .map_err(|_| crate::err!(EntropyFailure, "/dev/urandom read"))?;
    Ok(())
}

#[cfg(all(
    feature = "std",
    unix,
    not(target_os = "android"),
    not(all(target_vendor = "apple", not(target_os = "macos")))
))]
fn fill_impl(out: &mut [u8]) -> Result<()> {
    urandom(out)
}

#[cfg(not(all(feature = "std", any(windows, unix))))]
fn fill_impl(_out: &mut [u8]) -> Result<()> {
    Err(crate::err!(
        EntropyFailure,
        "no OS entropy backend for this target; seed the DRBG manually"
    ))
}

#[cfg(all(test, feature = "std", any(windows, unix)))]
mod tests {
    use super::*;

    #[test]
    fn produces_distinct_nonzero_output() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_ne!(a, [0u8; 32], "entropy source returned all zeroes");
        assert_ne!(a, b, "entropy source repeated itself");
    }

    #[test]
    fn empty_request_succeeds() {
        fill(&mut []).unwrap();
    }

    /// A request larger than any one read or system call returns in full:
    /// the loops that resume a short read are what this reaches. A megabyte
    /// of uniform bytes holds about 4096 zeroes, give or take 64; a buffer
    /// left partly unfilled holds far more.
    #[test]
    fn large_request_is_filled() {
        let mut big = std::vec![0u8; 1 << 20];
        fill(&mut big).unwrap();
        let zeroes = big.iter().filter(|&&b| b == 0).count();
        assert!(zeroes < 8192, "{zeroes} zero bytes in 1 MiB: not filled");
    }

    /// On Android the system call is the source, not the fallback: a kernel
    /// new enough for any supported Android has it, and the app seccomp
    /// policy allows it. If this fails, `fill` is reading the device file.
    #[test]
    #[cfg(target_os = "android")]
    fn android_uses_the_system_call() {
        let mut a = [0u8; 64];
        assert!(
            android::getrandom(&mut a).unwrap(),
            "getrandom(2) unavailable"
        );
        assert_ne!(a, [0u8; 64]);
    }
}
