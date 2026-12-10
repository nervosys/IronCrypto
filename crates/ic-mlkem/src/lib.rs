//! ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203) post-quantum key
//! encapsulation, each checked against NIST's ACVP vectors.
//!
//! Read [`VERIFICATION`] before using any of this.

#![cfg_attr(not(feature = "std"), no_std)]
// `deny` rather than `forbid`: the AVX2 modules are allowed unsafe, for the
// intrinsics and the generated assembly, the AVX-512 one for its assembly, and so is each runtime-detected call into it, one
// `#[allow(unsafe_code)]` function at a time. Unsafe anywhere else is a
// compile error.
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

// AVX2 NTT and base multiplication, behind runtime detection. See `avx2`;
// the kernels that see secrets are generated assembly, `avx2_kernels`.
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod avx2;
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod avx2_kernels;
// The intrinsics the kernels replaced, a second oracle for the tests.
#[cfg(all(test, target_arch = "x86_64", feature = "std"))]
#[allow(unsafe_code)]
mod avx2_oracle;

// SampleNTT's rejection step on AVX-512, in assembly, behind runtime
// detection. See `avx512`.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[allow(unsafe_code)]
mod avx512;

/// The AVX2 routines that see secrets, for `scripts/ct-audit` to read after
/// LTO. Not API, not covered by semver. Never executed.
///
/// `rej_uniform` and `all_below_q_12` are left out: the matrix `A` and the
/// encapsulation key they read are public.
#[cfg(all(target_arch = "x86_64", feature = "ct-probes"))]
#[allow(unsafe_code)]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod ct_probes {
    use super::avx2;

    /// The forward NTT, on `s`, `e`, `y` and the rest.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn ntt(c: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::ntt(c) }
    }

    /// The inverse NTT.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn inv_ntt(c: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::inv_ntt(c) }
    }

    /// Base multiplication, accumulating; decapsulation's `s` is one input.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn basemul_add(acc: &mut [i16; 256], a: &[i16; 256], b: &[i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::basemul_add(acc, a, b) }
    }

    /// Compression to one bit: the message decryption recovers.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn compress_1(c: &[i16; 256], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::compress(c, 1, out) }
    }

    /// Compression to eleven bits, of the re-encryption's `u` at ML-KEM-1024.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn compress_11(c: &[i16; 256], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::compress(c, 11, out) }
    }

    /// Twelve-bit decoding, of the decapsulation key's `s`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn decode12(bytes: &[u8; 384], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::decode12(bytes, out) }
    }

    /// `SamplePolyCBD_2`, of the noise's secret bits.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn cbd2(bytes: &[u8; 128], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::cbd2(bytes, out) }
    }

    /// Reduction to canonical form, before a secret polynomial is encoded.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn normalize(c: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::normalize(c) }
    }

    /// Conversion to Montgomery form.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn to_mont(c: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::to_mont(c) }
    }

    /// Addition.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn add_assign(a: &mut [i16; 256], b: &[i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::add_assign(a, b) }
    }

    /// Barrett reduction.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn reduce(c: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::reduce(c) }
    }

    /// Subtraction (`v - s^T u` in decapsulation).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn sub_assign(a: &mut [i16; 256], b: &[i16; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::sub_assign(a, b) }
    }

    /// Fused `Decompress_1(ByteDecode_1(bytes))` on the secret message `m`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn decode_decompress_1(bytes: &[u8; 32], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::decode_decompress(bytes, 1, out) };
    }

    /// Fused `Decompress_4(ByteDecode_4(bytes))` (`v` in ML-KEM-512/768).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn decode_decompress_4(bytes: &[u8; 128], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::decode_decompress(bytes, 4, out) };
    }

    /// Fused `Decompress_5(ByteDecode_5(bytes))` (`v` in ML-KEM-1024).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn decode_decompress_5(bytes: &[u8; 160], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::decode_decompress(bytes, 5, out) };
    }

    /// Fused `Decompress_10(ByteDecode_10(bytes))` (`u` in ML-KEM-512/768).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn decode_decompress_10(bytes: &[u8; 320], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::decode_decompress(bytes, 10, out) };
    }

    /// Fused `Decompress_11(ByteDecode_11(bytes))` (`u` in ML-KEM-1024).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn decode_decompress_11(bytes: &[u8; 352], out: &mut [i16; 256]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::decode_decompress(bytes, 11, out) };
    }

    /// Bitwise multiply-free `ByteEncode_4` on AVX2.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn byte_encode_4(c: &[i16; 256], out: &mut [u8; 128]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::byte_encode(c, 4, out) };
    }

    /// Bitwise multiply-free `ByteEncode_5` on AVX2.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn byte_encode_5(c: &[i16; 256], out: &mut [u8; 160]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::byte_encode(c, 5, out) };
    }

    /// Bitwise multiply-free `ByteEncode_10` on AVX2.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn byte_encode_10(c: &[i16; 256], out: &mut [u8; 320]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::byte_encode(c, 10, out) };
    }

    /// Bitwise multiply-free `ByteEncode_11` on AVX2.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn byte_encode_11(c: &[i16; 256], out: &mut [u8; 352]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::byte_encode(c, 11, out) };
    }

    /// Bitwise multiply-free `ByteEncode_12` on AVX2 (secret key `s`).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn byte_encode_12(c: &[i16; 256], out: &mut [u8; 384]) {
        // SAFETY: as the caller guarantees.
        let _ = unsafe { avx2::byte_encode(c, 12, out) };
    }
}
pub mod encode;
// Test-only support for IronProof: a FIPS 203 reference file from the
// portable transform, for its Lean proof of the NTT, and a pin of the AVX2
// NTT driver's call order, for its composition of the proved AVX2 blocks.
#[cfg(test)]
mod ironproof;
pub mod kem;
pub mod kem1024;
pub mod kem512;
#[cfg(feature = "std")]
mod lanes;
pub mod poly;
pub mod sample;
mod scheme;

pub use kem::MlKem768;
pub use kem1024::MlKem1024;
pub use kem512::MlKem512;

/// [`kem::PreparedEncapsulationKey`]: an ML-KEM-768 encapsulation key
/// checked and expanded once, for repeated encapsulation to it.
pub type MlKem768PreparedEncapsulationKey = kem::PreparedEncapsulationKey;
/// [`kem::PreparedDecapsulationKey`]: an ML-KEM-768 decapsulation key
/// checked and expanded once.
pub type MlKem768PreparedDecapsulationKey = kem::PreparedDecapsulationKey;
/// [`kem512::PreparedEncapsulationKey`], for ML-KEM-512.
pub type MlKem512PreparedEncapsulationKey = kem512::PreparedEncapsulationKey;
/// [`kem512::PreparedDecapsulationKey`], for ML-KEM-512.
pub type MlKem512PreparedDecapsulationKey = kem512::PreparedDecapsulationKey;
/// [`kem1024::PreparedEncapsulationKey`], for ML-KEM-1024.
pub type MlKem1024PreparedEncapsulationKey = kem1024::PreparedEncapsulationKey;
/// [`kem1024::PreparedDecapsulationKey`], for ML-KEM-1024.
pub type MlKem1024PreparedDecapsulationKey = kem1024::PreparedDecapsulationKey;

/// What has and has not been checked.
pub const VERIFICATION: &str = "components verified against independent oracles; \
                                each parameter set against 50 NIST ACVP cases \
                                (25 key generation, 25 encapsulation)";
