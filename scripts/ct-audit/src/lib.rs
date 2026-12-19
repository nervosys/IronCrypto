//! Stable symbols for inspecting the actual library implementations after LTO.
//! Fixed public parameters remove control flow that is unrelated to secrets.
#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub fn ct_reduce_q(r: i32) -> i32 {
    ic_mldsa::rounding::reduce_q(r)
}

#[no_mangle]
pub fn ct_power2round(r: i32) -> (i32, i32) {
    ic_mldsa::rounding::power2round(r)
}

#[no_mangle]
pub fn ct_decompose_32(r: i32) -> (i32, i32) {
    ic_mldsa::rounding::decompose(r, ic_mldsa::rounding::GAMMA2_32)
}

#[no_mangle]
pub fn ct_decompose_88(r: i32) -> (i32, i32) {
    ic_mldsa::rounding::decompose(r, ic_mldsa::rounding::GAMMA2_88)
}

macro_rules! compress {
    ($name:ident, $d:expr) => {
        #[no_mangle]
        pub fn $name(x: i16) -> u16 {
            ic_mlkem::encode::compress(x, $d)
        }
    };
}

compress!(ct_compress_1, 1);
compress!(ct_compress_4, 4);
compress!(ct_compress_5, 5);
compress!(ct_compress_10, 10);
compress!(ct_compress_11, 11);

// ML-KEM's secret-handling scalar helpers: the noise sampler a word at a
// time, the decapsulation key's twelve-bit decode and its reduction, and the
// two reductions every NTT coefficient passes through.
#[no_mangle]
pub fn ct_cbd2(w: u32) -> [i16; 8] {
    ic_mlkem::sample::cbd2(w)
}

#[no_mangle]
pub fn ct_cbd3(w: u32) -> [i16; 4] {
    ic_mlkem::sample::cbd3(w)
}

#[no_mangle]
pub fn ct_reduce_12(x: u16) -> i16 {
    ic_mlkem::encode::reduce_12(x)
}

#[no_mangle]
pub fn ct_unpack8_12(bytes: &[u8; 16]) -> [u16; 8] {
    ic_mlkem::encode::unpack8::<12>(bytes)
}

#[no_mangle]
pub fn ct_pack8_12(v: &[i16; 8]) -> [u8; 16] {
    ic_mlkem::encode::pack8::<12>(v)
}

#[no_mangle]
pub fn ct_barrett_reduce(a: i16) -> i16 {
    ic_mlkem::poly::barrett_reduce(a)
}

#[no_mangle]
pub fn ct_montgomery_reduce(a: i32) -> i16 {
    ic_mlkem::poly::montgomery_reduce(a)
}

// 64-bit portable post-quantum bit packing/unpacking specializations: ML-KEM's
// scalar `u64`/`u32` `ByteEncode_12` (secret key `s`) and ML-DSA's specialized
// `bit_pack` / `bit_unpack` for `s1`/`s2` (`eta = 2`, `eta = 4`), `t0`
// (`d = 13`), and `ExpandMask` (`gamma1 = 2^17`, `2^19`).
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mlkem_byte_encode_12(p: &ic_mlkem::poly::Poly, out: &mut [u8; 384]) {
    ic_mlkem::encode::byte_encode(p, 12, out);
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mldsa_bit_pack_eta2(p: &ic_mldsa::poly::Poly, out: &mut [u8; 96]) {
    ic_mldsa::encode::bit_pack(p, 2, ic_mldsa::encode::ETA2_BITS, out);
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mldsa_bit_unpack_eta2(data: &[u8; 96], p: &mut ic_mldsa::poly::Poly) {
    ic_mldsa::encode::bit_unpack(data, 2, ic_mldsa::encode::ETA2_BITS, p);
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mldsa_bit_pack_eta4(p: &ic_mldsa::poly::Poly, out: &mut [u8; 128]) {
    ic_mldsa::encode::bit_pack(p, 4, ic_mldsa::encode::ETA4_BITS, out);
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mldsa_bit_unpack_eta4(data: &[u8; 128], p: &mut ic_mldsa::poly::Poly) {
    ic_mldsa::encode::bit_unpack(data, 4, ic_mldsa::encode::ETA4_BITS, p);
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mldsa_bit_pack_t0(p: &ic_mldsa::poly::Poly, out: &mut [u8; 416]) {
    ic_mldsa::encode::bit_pack(
        p,
        1 << (ic_mldsa::rounding::D - 1),
        ic_mldsa::encode::T0_BITS,
        out,
    );
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mldsa_bit_unpack_t0(data: &[u8; 416], p: &mut ic_mldsa::poly::Poly) {
    ic_mldsa::encode::bit_unpack(
        data,
        1 << (ic_mldsa::rounding::D - 1),
        ic_mldsa::encode::T0_BITS,
        p,
    );
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mldsa_bit_unpack_y18(data: &[u8; 576], p: &mut ic_mldsa::poly::Poly) {
    ic_mldsa::encode::bit_unpack(data, 1 << 17, 18, p);
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_mldsa_bit_unpack_y20(data: &[u8; 640], p: &mut ic_mldsa::poly::Poly) {
    ic_mldsa::encode::bit_unpack(data, 1 << 19, 20, p);
}

// FrodoKEM-1344's secret-handling helpers: the CDT sampler over the whole
// table, applied to every entry of S, S', E, E' and E''; the decoding of one
// entry of M = C - B'S, the recovered message; and decapsulation's
// comparison of the ciphertext with its re-encryption, folded into the
// choice between k' and the rejection value s, on eight entries, into an out-parameter.
#[no_mangle]
pub fn ct_frodo_sample(r: u16) -> u16 {
    ic_frodokem::ct_probes::sample(r)
}

#[no_mangle]
pub fn ct_frodo_decode(c: u16) -> u8 {
    ic_frodokem::ct_probes::decode(c)
}

#[no_mangle]
pub fn ct_frodo_verify_select(
    packed: &[u8; 16],
    words: &[u16; 8],
    k: &[u8; 32],
    s: &[u8; 32],
    out: &mut [u8; 32],
) {
    ic_frodokem::ct_probes::verify_select(packed, words, k, s, out)
}

// The other FrodoKEM sets' tables and (D, B), and FrodoKEM-640's comparison
// of 15-bit packed entries. eFrodoKEM shares each with the salted set of its
// size.
#[no_mangle]
pub fn ct_frodo_sample_976(r: u16) -> u16 {
    ic_frodokem::ct_probes::sample_976(r)
}

#[no_mangle]
pub fn ct_frodo_sample_640(r: u16) -> u16 {
    ic_frodokem::ct_probes::sample_640(r)
}

#[no_mangle]
pub fn ct_frodo_decode_976(c: u16) -> u8 {
    ic_frodokem::ct_probes::decode_976(c)
}

#[no_mangle]
pub fn ct_frodo_decode_640(c: u16) -> u8 {
    ic_frodokem::ct_probes::decode_640(c)
}

#[no_mangle]
pub fn ct_frodo_verify_select_640(
    packed: &[u8; 15],
    words: &[u16; 8],
    k: &[u8; 16],
    s: &[u8; 16],
    out: &mut [u8; 16],
) {
    ic_frodokem::ct_probes::verify_select_640(packed, words, k, s, out)
}

#[no_mangle]
pub fn ct_select_u32(flag: u8, a: u32, b: u32) -> u32 {
    ic_core::ct::select_u32(ic_core::ct::Choice::from_u8(flag), a, b)
}

#[no_mangle]
pub fn ct_select_u64(flag: u8, a: u64, b: u64) -> u64 {
    ic_core::ct::select_u64(ic_core::ct::Choice::from_u8(flag), a, b)
}

#[no_mangle]
pub fn ct_select_u8(flag: u8, a: u8, b: u8) -> u8 {
    ic_core::ct::select_u8(ic_core::ct::Choice::from_u8(flag), a, b)
}

#[no_mangle]
pub fn ct_eq_4(a: &[u8; 4], b: &[u8; 4]) -> bool {
    ic_core::ct::verify(a, b)
}

#[no_mangle]
pub fn ct_zero_4(a: &[u8; 4]) -> u8 {
    ic_core::ct::is_zero(a).unwrap_u8()
}

#[no_mangle]
pub fn ct_lt_be_4(a: &[u8; 4], b: &[u8; 4]) -> u8 {
    ic_core::ct::lt_be(a, b).unwrap_u8()
}

#[no_mangle]
pub fn ct_cmov_4(flag: u8, dst: &mut [u8; 4], src: &[u8; 4]) {
    ic_core::ct::cmov(ic_core::ct::Choice::from_u8(flag), dst, src);
}

#[no_mangle]
pub fn ct_cswap_4(flag: u8, a: &mut [u8; 4], b: &mut [u8; 4]) {
    ic_core::ct::cswap(ic_core::ct::Choice::from_u8(flag), a, b);
}

#[no_mangle]
pub fn ct_hex_encode(input: &[u8; 1], output: &mut [u8; 2]) {
    let _ = ic_core::codec::hex_encode(input, output);
}

#[no_mangle]
pub fn ct_base64_encode(input: &[u8; 3], output: &mut [u8; 4]) {
    let _ = ic_core::codec::base64_encode(input, output);
}

#[no_mangle]
pub fn ct_base64url_encode(input: &[u8; 3], output: &mut [u8; 4]) {
    let _ = ic_core::codec::base64url_encode(input, output);
}

#[no_mangle]
pub fn ct_base64url_decode(input: &[u8; 4], output: &mut [u8; 3]) {
    let _ = ic_core::codec::base64url_decode(input, output);
}

#[no_mangle]
pub fn ct_base64url_encode_nopad(input: &[u8; 2], output: &mut [u8; 3]) {
    let _ = ic_core::codec::base64url_encode_nopad(input, output);
}

#[no_mangle]
pub fn ct_base64url_decode_nopad(input: &[u8; 3], output: &mut [u8; 2]) {
    let _ = ic_core::codec::base64url_decode_nopad(input, output);
}

// P-256: the field and scalar operations that hashing to the curve, the OPRF,
// ECDH and ECDSA are composed of.
macro_rules! p256_probes {
    ($reduce:ident, $add:ident, $sub:ident, $mul:ident, $neg:ident, $cmov:ident, $eq:ident, $odd:ident,
     $m:ident :: { $r:ident, $a:ident, $s:ident, $mu:ident, $n:ident, $c:ident, $e:ident, $o:ident }) => {
        #[no_mangle]
        pub fn $reduce(a: &[u8; 32]) -> [u8; 32] {
            ic_ec::ct_probes::$r(a)
        }
        #[no_mangle]
        pub fn $add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            ic_ec::ct_probes::$a(a, b)
        }
        #[no_mangle]
        pub fn $sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            ic_ec::ct_probes::$s(a, b)
        }
        #[no_mangle]
        pub fn $mul(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            ic_ec::ct_probes::$mu(a, b)
        }
        #[no_mangle]
        pub fn $neg(a: &[u8; 32]) -> [u8; 32] {
            ic_ec::ct_probes::$n(a)
        }
        #[no_mangle]
        pub fn $cmov(flag: u8, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            ic_ec::ct_probes::$c(flag, a, b)
        }
        #[no_mangle]
        pub fn $eq(a: &[u8; 32], b: &[u8; 32]) -> u8 {
            ic_ec::ct_probes::$e(a, b)
        }
        #[no_mangle]
        pub fn $odd(a: &[u8; 32]) -> u8 {
            ic_ec::ct_probes::$o(a)
        }
    };
}

p256_probes!(
    ct_p256_fp_reduce, ct_p256_fp_add, ct_p256_fp_sub, ct_p256_fp_mul, ct_p256_fp_neg,
    ct_p256_fp_cmov, ct_p256_fp_eq, ct_p256_fp_is_odd,
    m::{ fp_reduce, fp_add, fp_sub, fp_mul, fp_neg, fp_cmov, fp_eq, fp_is_odd }
);
p256_probes!(
    ct_p256_fn_reduce, ct_p256_fn_add, ct_p256_fn_sub, ct_p256_fn_mul, ct_p256_fn_neg,
    ct_p256_fn_cmov, ct_p256_fn_eq, ct_p256_fn_is_odd,
    m::{ fn_reduce, fn_add, fn_sub, fn_mul, fn_neg, fn_cmov, fn_eq, fn_is_odd }
);

// The generic curves' incomplete additions, on P-256: the Jacobian one the
// generic multiplication adds each digit with, and the mixed one with its
// keep mask that the generator table and a prepared key add with. Each
// selects its result by two identity masks, each behind a register barrier.
// Montgomery-form words in and out.
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_add_unequal(p: &[[u64; 4]; 3], q: &[[u64; 4]; 3]) -> [[u64; 4]; 3] {
    ic_ec::ct_probes::p256_add_unequal(p, q)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_add_affine_or_keep(
    p: &[[u64; 4]; 3],
    q: &[[u64; 4]; 2],
    keep: u64,
) -> [[u64; 4]; 3] {
    ic_ec::ct_probes::p256_add_affine_or_keep(p, q, keep)
}

// The generic windowed multiplication, `k * p`, the scalar secret
// (`Point::mul_scalar_generic`), on P-256 and P-384: what their ECDH runs
// on every target but x86-64, and on x86-64 without BMI2 and ADX. The
// recoding, the public point's Jacobian window, every digit's read,
// doublings and addition, and the complete addition at the end. Its loops
// over public counts and its copies between frame addresses are excused by
// rule in check-ct.py, up to a ceiling. 64-bit targets only, as the
// additions above.
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_mul_scalar_generic(p: &[[u64; 4]; 3], k: &[u64; 4]) -> [[u64; 4]; 3] {
    ic_ec::ct_probes::p256_mul_scalar_generic(p, k)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_mul_scalar_generic(p: &[[u64; 6]; 3], k: &[u64; 6]) -> [[u64; 6]; 3] {
    ic_ec::ct_probes::p384_mul_scalar_generic(p, k)
}

// The secret digit's read of a window, on every 64-bit target, each into
// the caller's entry: every entry under a mask, and `y` negated in place for
// a negative digit. A prepared P-384 key's affine window (ECDH), the P-256
// generator table's thirty-two affine entries (signing; the SSE2 scan, as
// without `std` there is no AVX2 detection), and the Jacobian windows of
// P-256 and P-384 (the multiplications by a point). Each loop over the
// entries is excused by rule in check-ct.py, up to a ceiling, and each frame
// must be left with nothing but zeros where it stored (`STACK_CLEAN`).
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_comb_select(
    comb: &ic_ec::ct_probes::P384Comb,
    digit: i8,
    out: &mut ic_ec::ct_probes::P384AffineEntry,
) {
    ic_ec::ct_probes::p384_comb_select(comb, digit, out)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_table_select(
    table: &ic_ec::ct_probes::P256Table,
    digit: i8,
    out: &mut ic_ec::ct_probes::P256AffineEntry,
) {
    ic_ec::ct_probes::p256_table_select(table, digit, out)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_window_select(
    window: &ic_ec::ct_probes::P256Window,
    digit: i8,
    out: &mut ic_ec::ct_probes::P256JacobianEntry,
) {
    ic_ec::ct_probes::p256_window_select(window, digit, out)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_window_select(
    window: &ic_ec::ct_probes::P384Window,
    digit: i8,
    out: &mut ic_ec::ct_probes::P384JacobianEntry,
) {
    ic_ec::ct_probes::p384_window_select(window, digit, out)
}

// The divsteps inversions of P-256's and P-384's two rings, on every
// 64-bit target: x86-64 runs the steps in assembly (`safegcd_x86`), the
// others in Rust (`safegcd::hdstep` for P-256, `divstep` for P-384).
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_fp_invert(a: &[u64; 4]) -> [u64; 4] {
    ic_ec::ct_probes::p256_fp_invert(a)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_fn_invert(a: &[u64; 4]) -> [u64; 4] {
    ic_ec::ct_probes::p256_fn_invert(a)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_fp_invert(a: &[u64; 6]) -> [u64; 6] {
    ic_ec::ct_probes::p384_fp_invert(a)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_fn_invert(a: &[u64; 6]) -> [u64; 6] {
    ic_ec::ct_probes::p384_fn_invert(a)
}

// Ed448 / X448's 448-bit field inversion by Bernstein-Yang divsteps, on every
// 64-bit target: 21 written-out batches of 62 divsteps, straight-line with no
// loop (assembly on x86-64, Rust `divstep` elsewhere).
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_safegcd_invert_448(a: &[u64; 7]) -> [u64; 7] {
    ic_ec::ct_probes::safegcd_invert_448(a)
}

// Ed448's signing, portable on every target: the field, the table read and
// the recoding of the secret nonce, the group operations, the windowed
// multiplication, and the scalar arithmetic modulo L.
#[no_mangle]
pub fn ct_ed448_fe_mul(a: &[u64; 8], b: &[u64; 8]) -> [u64; 8] {
    ic_ec::ct_probes::ed448::fe_mul(a, b)
}

#[no_mangle]
pub fn ct_ed448_fe_square(a: &[u64; 8]) -> [u64; 8] {
    ic_ec::ct_probes::ed448::fe_square(a)
}

#[no_mangle]
pub fn ct_ed448_fe_invert(a: &[u64; 8]) -> [u64; 8] {
    ic_ec::ct_probes::ed448::fe_invert(a)
}

#[no_mangle]
pub fn ct_ed448_fe_to_bytes(a: &[u64; 8]) -> [u8; 56] {
    ic_ec::ct_probes::ed448::fe_to_bytes(a)
}

#[no_mangle]
pub fn ct_ed448_select(window: &[[u64; 16]; 8], digit: i8) -> [u64; 16] {
    ic_ec::ct_probes::ed448::select(window, digit)
}

#[no_mangle]
pub fn ct_ed448_signed_digits(k: &[u8; 57]) -> [i8; 114] {
    ic_ec::ct_probes::ed448::signed_digits_of(k)
}

#[no_mangle]
pub fn ct_ed448_add_affine(out: &mut [u64; 24], p: &[u64; 24], q: &[u64; 16]) {
    ic_ec::ct_probes::ed448::add_affine(out, p, q)
}

#[no_mangle]
pub fn ct_ed448_double(out: &mut [u64; 24], p: &[u64; 24]) {
    ic_ec::ct_probes::ed448::double(out, p)
}

#[no_mangle]
pub fn ct_ed448_mul_scalar(out: &mut [u64; 24], p: &[u64; 24], k: &[u8; 57]) {
    ic_ec::ct_probes::ed448::mul_scalar(out, p, k)
}

#[no_mangle]
pub fn ct_ed448_reduce(x: &[u8; 114]) -> [u8; 57] {
    ic_ec::ct_probes::ed448::reduce_hash(x)
}

#[no_mangle]
pub fn ct_ed448_mul_add(k: &[u8; 57], s: &[u8; 57], r: &[u8; 57]) -> [u8; 57] {
    ic_ec::ct_probes::ed448::mul_add_of(k, s, r)
}

// P-521's 58-bit field and the constant-time variable-base multiplication
// on it (ECDH): the product, the square, a doubling, one digit's mixed
// addition with its selects, and the whole multiplication. 64-bit only.
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p521_58_mul(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
    ic_ec::ct_probes::p521_58::mul(a, b)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p521_58_square(a: &[u64; 9]) -> [u64; 9] {
    ic_ec::ct_probes::p521_58::square(a)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p521_58_double(p: &[[u64; 9]; 3]) -> [[u64; 9]; 3] {
    ic_ec::ct_probes::p521_58::double(p)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p521_58_add_affine(p: &[[u64; 9]; 3], q: &[[u64; 9]; 2], keep: u64) -> [[u64; 9]; 3] {
    ic_ec::ct_probes::p521_58::add_affine(p, q, keep)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p521_58_mul_scalar(p: &[[u64; 9]; 3], k: &[u8; 66]) -> [[u64; 9]; 3] {
    ic_ec::ct_probes::p521_58::mul_scalar(p, k)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p521_digits6(bytes: &[u8; 66], digits: &mut [i8; 87]) {
    ic_ec::ct_probes::p521_58::digits6(bytes, digits)
}

// X448's ladder on Ed448's field: the 448 steps, their conditional swaps on
// the secret scalar's bits, and the final inversion.
#[no_mangle]
pub fn ct_x448_ladder(k: &[u8; 56], u: &[u8; 56]) -> [u8; 56] {
    ic_ec::ct_probes::x448::ladder(k, u)
}

// x86-64: X448's ladder on MULX/ADCX/ADOX (ic_ec's x448::adx, generated by
// scripts/gen_adx_521_448.py): the step, one straight-line block over the
// workspace; the whole ladder around it, its 448 steps a counter loop; and
// the field's product and square on their own, the instructions the step is
// made of. Compiled to be read, never run: they need BMI2 and ADX.
#[cfg(target_arch = "x86_64")]
mod x86_x448 {
    use ic_ec::ct_probes::x448::adx as p;

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_x448_adx_step(ws: &mut [u64; p::WS], mask: u64) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::step(ws, mask) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_x448_adx_ladder(k: &[u8; 56], u: &[u8; 56]) -> [u8; 56] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ladder(k, u) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p448_adx_mul(a: &[u64; 7], b: &[u64; 7]) -> [u64; 7] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::mul(a, b) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p448_adx_sqr(a: &[u64; 7]) -> [u64; 7] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::sqr(a) }
    }
}

// x86-64: P-521's Jacobian doubling and mixed addition on MULX/ADX, each one
// straight-line block over a workspace of saturated words, the field's
// product and square on their own, and the whole constant-time ECDH
// multiplication that runs the blocks. Never run: BMI2 and ADX.
#[cfg(target_arch = "x86_64")]
mod x86_p521 {
    use ic_ec::ct_probes::p521_58::adx as p;

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p521_adx_double(ws: &mut [u64; p::WS]) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::double(ws) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p521_adx_add_affine(
        ws: &mut [u64; p::WS],
        x: &[u64; 9],
        y: &[u64; 9],
        keep: u64,
    ) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::add_affine(ws, x, y, keep) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p521_adx_mul(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::mul(a, b) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p521_adx_sqr(a: &[u64; 9]) -> [u64; 9] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::sqr(a) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p521_adx_mul_scalar(pt: &[[u64; 9]; 3], k: &[u8; 66]) -> [[u64; 9]; 3] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::mul_scalar(pt, k) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_p521_adx_scan_affine(
        out: &mut [u64; 18],
        entries: &[[u64; 18]; 32],
        masks: &[u64; 32],
    ) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::scan_affine(out, entries, masks) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p521_adx_table_mul(windows: &p::Table, k: &[u8; 66]) -> [[u64; 9]; 3] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::table_mul(windows, k) }
    }
}

// x86-64: P-521's four-lane AVX-512 IFMA field multiplication (`mul4_asm`),
// constant-time 16-entry AVX2 window select (`select_window`), and whole
// variable-base scalar multiplication (`mul_scalar_impl`). Never run: requires
// AVX2 / AVX-512 IFMA.
#[cfg(target_arch = "x86_64")]
mod x86_p521_ifma {
    use ic_ec::ct_probes::p521_58::ifma as p;

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p521_ifma_mul4(a: &p::Lanes11, b: &p::Lanes11, out: &mut p::Lanes11) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::mul4(a, b, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_p521_ifma_select(
        table: &[p::Lanes11; 16],
        digit: i8,
        out: &mut p::Lanes11,
    ) -> u64 {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::select(table, digit, out) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p521_ifma_mul_scalar(pt: &[[u64; 9]; 3], k: &[u8; 66]) -> [[u64; 9]; 3] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::mul_scalar(pt, k) }
    }
}

// x86-64: Ed448 verification's doubling and addition on the same field, each
// one straight-line block over the workspace. Verification is variable time;
// these are read for the blocks themselves. Never run: BMI2 and ADX.
#[cfg(target_arch = "x86_64")]
mod x86_ed448 {
    use ic_ec::ct_probes::ed448::adx as p;

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_ed448_adx_double(ws: &mut [u64; p::WS]) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::double(ws) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_ed448_adx_add(ws: &mut [u64; p::WS], q: &[u64; 24]) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::add(ws, q) }
    }
}

// Ed25519's scalar arithmetic modulo L: the nonce and S are secret.
#[no_mangle]
pub fn ct_ed25519_reduce_wide(x: &[u8; 64]) -> [u8; 32] {
    ic_ec::ct_probes::ed25519_reduce_wide(x)
}

#[no_mangle]
pub fn ct_ed25519_mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    ic_ec::ct_probes::ed25519_mul_add(a, b, c)
}

// The portable radix-2^51 field's addition (`Fe::add` in ic-ec's field.rs),
// on the 64-bit targets: the field X25519 and Ed25519 run on without
// MULX/ADX, and the reference IronProof proves `ct_fe64_add` against, from
// this build's LLVM IR and assembly. Limbs in, limbs out.
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_fe51_add(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    ic_ec::ct_probes::fe51_add(a, b)
}

// P-256's portable field (`p256_field`'s module functions in ic-ec, not its
// `active` dispatch, which is the assembly on x86-64), on words below p, on
// the 64-bit targets: the field P-256 runs on aarch64, compiled everywhere
// pointers are 64 bits, for IronProof to read in this build's LLVM IR and
// assembly. Words in, words out.
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_field_add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    ic_ec::ct_probes::p256_field::add(a, b)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_field_sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    ic_ec::ct_probes::p256_field::sub(a, b)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_field_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    ic_ec::ct_probes::p256_field::mul(a, b)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p256_field_square(a: &[u64; 4]) -> [u64; 4] {
    ic_ec::ct_probes::p256_field::square(a)
}

// P-384's portable field (`Fp`'s generic Montgomery operations in ic-ec, not
// its `mul` and `square`, which on x86-64 dispatch to the MULX/ADX
// assembly), on words below p, on the 64-bit targets: the field P-384 runs
// on aarch64, compiled everywhere pointers are 64 bits, for IronProof to read
// in this build's LLVM IR and assembly. Words in, words out.
#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_field_add(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    ic_ec::ct_probes::p384_field::add(a, b)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_field_sub(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    ic_ec::ct_probes::p384_field::sub(a, b)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_field_mul(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    ic_ec::ct_probes::p384_field::mul(a, b)
}

#[cfg(target_pointer_width = "64")]
#[no_mangle]
pub fn ct_p384_field_square(a: &[u64; 6]) -> [u64; 6] {
    ic_ec::ct_probes::p384_field::square(a)
}

// The x86-64 Curve25519 backends. x86-64 only, which is the only target they
// compile for; scripts/check-ct.py requires these there and nowhere else.
#[cfg(target_arch = "x86_64")]
mod x86 {
    use ic_ec::ct_probes::x86 as p;

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_fe64_mul(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::fe64_mul(a, b) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_fe64_square(a: &[u8; 32]) -> [u8; 32] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::fe64_square(a) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_fe64_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::fe64_add(a, b) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_fe64_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::fe64_sub(a, b) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_fe64_mul121666(a: &[u8; 32]) -> [u8; 32] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::fe64_mul121666(a) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_fe64_invert(a: &[u8; 32]) -> [u8; 32] {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::fe64_invert(a) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_x25519_fe64_step(ws: &mut [u64; 76], swap: u64) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::x25519_step(ws, swap) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_x25519_fe64_double(ws: &mut [u64; 76]) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::x25519_double(ws) }
    }

    #[no_mangle]
    pub fn ct_ed25519_fe64_select(dst: &mut [u64; 16], table: &[[u64; 12]; 8], digit: i8) {
        p::ed25519_select(dst, table, digit)
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_ed25519_fe64_madd_ext2(ws: &mut p::Ws2) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ed25519_madd_ext2(ws) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_ed25519_fe64_scan(
        ws: &mut p::Ws2Scan,
        table: &[[u64; 12]; 16],
        d0: i8,
        d1: i8,
    ) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::wide::scan(ws, table, d0, d1) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_ed25519_fe64_madd_ext2_scan(
        ws: &mut p::Ws2Scan,
        table: &[[u64; 12]; 16],
        d0: i8,
        d1: i8,
    ) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::wide::madd_ext2_scan(ws, table, d0, d1) }
    }

    #[no_mangle]
    pub fn ct_ed25519_digits32(scalar: &[u8; 32]) -> [i8; 52] {
        p::ed25519_digits32(scalar)
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_ed25519_fe64_dbl_nadd(ws: &mut p::Ws) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ed25519_dbl_nadd(ws) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_ed25519_fe64_nsub_madd_msub(ws: &mut p::Ws) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ed25519_nsub_madd_msub(ws) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_x25519_ifma_step(
        s: &p::ifma::Lanes,
        x1: &[u64; 4],
        swap: u64,
    ) -> p::ifma::Lanes {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ifma::ladder_step(s, x1, swap) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_ed25519_ifma_select(t: &[p::ifma::Lanes; 8], digit: i8) -> p::ifma::Lanes {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ifma::select(t, digit) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_ed25519_ifma_add(a: &p::ifma::Lanes, n: &p::ifma::Lanes) -> p::ifma::Lanes {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ifma::add(a, n) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_ed25519_ifma_double(a: &p::ifma::Lanes) -> p::ifma::Lanes {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ifma::double(a) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_ed25519_ifma_negate(n: &p::ifma::Lanes) -> p::ifma::Lanes {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ifma::negate(n) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_x25519_ifma_ladder(
        a: &mut p::ifma::F4,
        o: &mut p::ifma::F4,
        x1: &p::ifma::F4,
        scalar: &[u8; 32],
        spill: &mut p::ifma::LadderLoopSpill,
    ) -> u64 {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ifma::x25519_ladder(a, o, x1, scalar, spill) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_f51x4_mul_base_dual(
        tables: &[[p::ifma::N4; 8]; 32],
        digits: &[i8; 64],
        acc: &mut p::ifma::Align64,
        op: &mut p::ifma::Align64,
    ) {
        // SAFETY: never executed; compiled to be read.
        unsafe { p::ifma::mul_base_dual(tables, digits, acc, op) }
    }
}

// RSA's windowed-exponentiation table read (ic-rsa) at 2048 bits: the masked
// scan, written through `out`. Compiled on every target; check-ct.py requires it
// on x86-64 only.
#[no_mangle]
pub fn ct_rsa_select_2048(table: &[[u64; 64]; 16], digit: u64, out: &mut [u64; 64]) {
    ic_rsa::ct_probes::select_2048(table, digit, out)
}

// The same read from the five-bit window's table of 32 entries: without
// `std`, as here, the SSE2 scan of every entry at every position.
#[no_mangle]
pub fn ct_rsa_select32_2048(table: &[[u64; 64]; 32], digit: u64, out: &mut [u64; 64]) {
    ic_rsa::ct_probes::select32_2048(table, digit, out)
}

// The table read at 8192 bits, the 128-word capacity's: no vector scan
// there, so the portable loop over every word of all sixteen entries.
#[no_mangle]
pub fn ct_rsa_select_8192(table: &[[u64; 128]; 16], digit: u64, out: &mut [u64; 128]) {
    ic_rsa::ct_probes::select_8192(table, digit, out)
}

// x86-64: P-256's MULX/ADX field sequences and the point formulas made of
// them. Compiled to be read, never run: they need BMI2 and ADX.
#[cfg(target_arch = "x86_64")]
mod x86_p256 {
    use core::mem::MaybeUninit;

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p256_fp_mul_adx(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::fp_mul_adx(a, b) }
    }

    // The field's addition and subtraction on words, the assembly alone.
    #[no_mangle]
    pub fn ct_p256_fp_add_words(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        ic_ec::ct_probes::fp_add_words(a, b)
    }

    #[no_mangle]
    pub fn ct_p256_fp_sub_words(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        ic_ec::ct_probes::fp_sub_words(a, b)
    }

    // The multiplication and squaring without ADX, on words.
    #[no_mangle]
    pub fn ct_p256_fp_mul_plain_words(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        ic_ec::ct_probes::fp_mul_plain_words(a, b)
    }

    #[no_mangle]
    pub fn ct_p256_fp_square_plain_words(a: &[u64; 4]) -> [u64; 4] {
        ic_ec::ct_probes::fp_square_plain_words(a)
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p256_fp_square_adx(a: &[u64; 4]) -> [u64; 4] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::fp_square_adx(a) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p256_point_double_adx(buf: &mut [MaybeUninit<u64>; 60]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::point_double_adx(buf) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p256_point_add_adx(buf: &mut [MaybeUninit<u64>; 96]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::point_add_adx(buf) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p256_point_add_affine_adx(buf: &mut [MaybeUninit<u64>; 80]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::point_add_affine_adx(buf) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p256_point_double_in_place_adx(buf: &mut [MaybeUninit<u64>; 48]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::point_double_in_place_adx(buf) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p384_fp_mul_adx(buf: &mut [MaybeUninit<u64>; 24]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_fp_mul_adx(buf) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p384_fp_sqr_adx(buf: &mut [MaybeUninit<u64>; 18]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_fp_sqr_adx(buf) }
    }

    /// P-521's field multiplication and squaring, reduced by its Mersenne
    /// prime.
    #[no_mangle]
    pub fn ct_p521_fp_mul_words(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
        ic_ec::ct_probes::p521_fp_mul_words(a, b)
    }

    #[no_mangle]
    pub fn ct_p521_fp_square_words(a: &[u64; 9]) -> [u64; 9] {
        ic_ec::ct_probes::p521_fp_square_words(a)
    }

    /// P-521's inversions by divsteps: the field's, and the scalar ring's,
    /// on ECDSA's secret nonce.
    #[no_mangle]
    pub fn ct_p521_fp_invert(a: &[u64; 9]) -> [u64; 9] {
        ic_ec::ct_probes::p521_fp_invert(a)
    }

    #[no_mangle]
    pub fn ct_p521_fn_invert(a: &[u64; 9]) -> [u64; 9] {
        ic_ec::ct_probes::p521_fn_invert(a)
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p384_fn_mul_adx(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_fn_mul_adx(a, b) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p384_point_double_adx(buf: &mut [MaybeUninit<u64>; 96]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_point_double_adx(buf) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p384_point_add_adx(buf: &mut [MaybeUninit<u64>; 150]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_point_add_adx(buf) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p384_point_add_affine_adx(buf: &mut [MaybeUninit<u64>; 126]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_point_add_affine_adx(buf) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p384_point_double_in_place_adx(buf: &mut [MaybeUninit<u64>; 78]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_point_double_in_place_adx(buf) }
    }

    /// One digit's addition in P-384's multiplication on MULX/ADX, the
    /// digit secret: the entry's read from an affine window, as in
    /// `ct_p384_comb_select`, the mixed addition, and the masks that select
    /// the identity cases. Its loop over the sixteen entries is excused by
    /// rule in check-ct.py, up to a ceiling; the doublings between digits
    /// are `ct_p384_point_double_in_place_adx`.
    ///
    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p384_ladder_add(
        comb: &ic_ec::ct_probes::P384Comb,
        digit: i8,
        buf: &mut [MaybeUninit<u64>; 126],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_ladder_add(comb, digit, buf) }
    }

    /// The same for P-256: the entry's read from the Jacobian window, the
    /// addition, and the masks; the doublings are
    /// `ct_p256_point_double_in_place_adx`.
    ///
    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p256_ladder_add(
        window: &ic_ec::ct_probes::P256Window,
        digit: i8,
        buf: &mut [MaybeUninit<u64>; 96],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p256_ladder_add(window, digit, buf) }
    }

    /// One digit of P-256's multiplication of the generator on MULX/ADX, as
    /// signing makes it, the digit secret: the entry's read from a window
    /// of thirty-two affine multiples, the mixed addition, and the masks.
    ///
    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_p256_table_add(
        table: &ic_ec::ct_probes::P256Table,
        digit: i8,
        buf: &mut [MaybeUninit<u64>; 80],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p256_table_add(table, digit, buf) }
    }

    /// The start of P-384's multiplication on MULX/ADX, the top digit
    /// secret: the entry's read, as in `ct_p384_ladder_add`, and the
    /// accumulator set from it, or to the identity for a zero digit, by the
    /// `top_zero` mask. Its loop over the sixteen entries is excused by rule
    /// in check-ct.py, up to a ceiling.
    #[no_mangle]
    pub fn ct_p384_mul_scalar_start(
        comb: &ic_ec::ct_probes::P384Comb,
        digit: i8,
        buf: &mut [MaybeUninit<u64>; 126],
    ) {
        ic_ec::ct_probes::p384_mul_scalar_start(comb, digit, buf)
    }

    /// The whole of P-384's multiplication on MULX/ADX, `k * p`, the scalar
    /// secret: the recoding, the public point's window, every digit's read,
    /// doublings and addition, the complete addition at the end, and the
    /// wipes. `k` is Montgomery-form words, `p` and the result Jacobian.
    /// Its loops over public counts and its copies between frame addresses
    /// are excused by rule in check-ct.py, up to a ceiling.
    ///
    /// Only where BMI2 and ADX are on for the whole build (check-ct.py's
    /// FEATURE_BUILDS): without them, a build without `std` has the field
    /// and the point formulas fall back to the generic arithmetic, which an
    /// ADX CPU never runs inside this multiplication.
    ///
    /// # Safety
    /// Requires BMI2 and ADX.
    #[cfg(all(target_feature = "bmi2", target_feature = "adx"))]
    #[no_mangle]
    pub unsafe fn ct_p384_mul_scalar(p: &[[u64; 6]; 3], k: &[u64; 6]) -> [[u64; 6]; 3] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p384_mul_scalar(p, k) }
    }

    /// The whole of P-256's multiplication on MULX/ADX, as
    /// `ct_p384_mul_scalar` is P-384's, read in the same build only.
    ///
    /// # Safety
    /// Requires BMI2 and ADX.
    #[cfg(all(target_feature = "bmi2", target_feature = "adx"))]
    #[no_mangle]
    pub unsafe fn ct_p256_mul_scalar(p: &[[u64; 4]; 3], k: &[u64; 4]) -> [[u64; 4]; 3] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { ic_ec::ct_probes::p256_mul_scalar(p, k) }
    }
}

// x86-64: P-256's and P-384's point formulas on AVX-512 IFMA, each one
// generated block of assembly; the secret digit's read of a window of lane
// vectors; and the conversion of a result back to the `Fp` form. Compiled to
// be read, never run: the kernels need AVX-512 IFMA, the scan AVX2.
#[cfg(target_arch = "x86_64")]
mod x86_nist_ifma {
    use ic_ec::ct_probes::nist_ifma as p;

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_double(
        a: &[p::P256; 3],
        b: &[p::P256; 2],
        m: &[u64; 12],
        o: &mut [p::P256; 3],
        t: &mut [u64; p::P256_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_double(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_add(
        a: &[p::P256; 3],
        b: &[p::P256; 2],
        m: &[u64; 12],
        o: &mut [p::P256; 3],
        t: &mut [u64; p::P256_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_add(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_madd(
        a: &[p::P256; 3],
        b: &[p::P256; 2],
        m: &[u64; 12],
        o: &mut [p::P256; 3],
        t: &mut [u64; p::P256_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_madd(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_madd4(
        a: &[p::P256; 3],
        b: &[p::P256; 2],
        m: &[u64; 12],
        o: &mut [p::P256; 3],
        t: &mut [u64; p::P256_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_madd4(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_from_fp(
        a: &[p::P256; 3],
        b: &[p::P256; 2],
        m: &[u64; 12],
        o: &mut [p::P256; 3],
        t: &mut [u64; p::P256_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_from_fp(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_to_fp(
        a: &[p::P256; 3],
        b: &[p::P256; 2],
        m: &[u64; 12],
        o: &mut [p::P256; 3],
        t: &mut [u64; p::P256_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_to_fp(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_to_fp4(
        a: &[p::P256; 3],
        b: &[p::P256; 2],
        m: &[u64; 12],
        o: &mut [p::P256; 3],
        t: &mut [u64; p::P256_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_to_fp4(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_select(w: &[p::P256; 16], digit: i8, out: &mut p::P256) -> [u64; 2] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::p256_select(w, digit, out) }
    }

    /// The window scan `ct_p256_ifma_select` hands the masks to by
    /// address, alone: STACK_CLEAN in check-ct.py.
    ///
    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_scan(w: &[p::P256; 16], masks: &[u64; 16], out: &mut p::P256) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::p256_scan(w, masks, out) }
    }

    #[no_mangle]
    pub fn ct_p256_ifma_from_limbs(limbs: &[u64; 5]) -> [u64; 4] {
        p::p256_from_limbs(limbs)
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_proj_double_n(
        a: &mut p::P256,
        o: &mut p::P256,
        t: &mut p::P256ProjSpill,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_proj_double_n(a, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p256_proj_add_ct(
        a: &p::P256,
        b: &p::P256,
        m: &[u64; 3],
        o: &mut p::P256,
        t: &mut p::P256ProjSpill,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_proj_add_ct(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX2, AVX-512F and AVX-512VL.
    #[no_mangle]
    pub unsafe fn ct_p256_proj_scan16(w: &[p::P256; 16], masks: &[u64; 16], out: &mut p::P256) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512VL.
        unsafe { p::p256_proj_scan16(w, masks, out) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_double(
        a: &[p::P384; 3],
        b: &[p::P384; 2],
        m: &[u64; 12],
        o: &mut [p::P384; 3],
        t: &mut [u64; p::P384_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p384_double(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_add(
        a: &[p::P384; 3],
        b: &[p::P384; 2],
        m: &[u64; 12],
        o: &mut [p::P384; 3],
        t: &mut [u64; p::P384_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p384_add(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_madd(
        a: &[p::P384; 3],
        b: &[p::P384; 2],
        m: &[u64; 12],
        o: &mut [p::P384; 3],
        t: &mut [u64; p::P384_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p384_madd(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_madd4(
        a: &[p::P384; 3],
        b: &[p::P384; 2],
        m: &[u64; 12],
        o: &mut [p::P384; 3],
        t: &mut [u64; p::P384_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p384_madd4(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_from_fp(
        a: &[p::P384; 3],
        b: &[p::P384; 2],
        m: &[u64; 12],
        o: &mut [p::P384; 3],
        t: &mut [u64; p::P384_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p384_from_fp(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_to_fp(
        a: &[p::P384; 3],
        b: &[p::P384; 2],
        m: &[u64; 12],
        o: &mut [p::P384; 3],
        t: &mut [u64; p::P384_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p384_to_fp(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_to_fp4(
        a: &[p::P384; 3],
        b: &[p::P384; 2],
        m: &[u64; 12],
        o: &mut [p::P384; 3],
        t: &mut [u64; p::P384_SPILL],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p384_to_fp4(a, b, m, o, t) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_select(w: &[p::P384; 16], digit: i8, out: &mut p::P384) -> [u64; 2] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::p384_select(w, digit, out) }
    }

    /// The window scan `ct_p384_ifma_select` hands the masks to by
    /// address, alone: STACK_CLEAN in check-ct.py.
    ///
    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_scan(w: &[p::P384; 16], masks: &[u64; 16], out: &mut p::P384) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::p384_scan(w, masks, out) }
    }

    #[no_mangle]
    pub fn ct_p384_ifma_from_limbs(limbs: &[u64; 8]) -> [u64; 6] {
        p::p384_from_limbs(limbs)
    }

    /// The whole of P-256's multiplication on AVX-512 IFMA, `k * p`, the
    /// scalar secret: the recoding, the window of lane vectors built from
    /// the public point, every digit's read, the kernels, the complete
    /// addition in the `Fp` form, the wipes and the vector clear; not the
    /// MCDT guard around it. `k` Montgomery-form words, `p` and the result
    /// Jacobian. Read only where BMI2 and ADX are on for the whole build
    /// (check-ct.py's FEATURE_BUILDS), as on every CPU with IFMA: without
    /// them, a build without `std` has the `Fp` arithmetic inside fall back
    /// to the generic word loop, which such a CPU never runs here.
    ///
    /// # Safety
    /// Requires AVX-512 IFMA (and what `Ifma::get` asks with it).
    #[cfg(all(target_feature = "bmi2", target_feature = "adx"))]
    #[no_mangle]
    pub unsafe fn ct_p256_ifma_mul_scalar(pt: &[[u64; 4]; 3], k: &[u64; 4]) -> [[u64; 4]; 3] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p256_mul_scalar(pt, k) }
    }

    /// The same on P-384.
    ///
    /// # Safety
    /// Requires AVX-512 IFMA (and what `Ifma::get` asks with it).
    #[cfg(all(target_feature = "bmi2", target_feature = "adx"))]
    #[no_mangle]
    pub unsafe fn ct_p384_ifma_mul_scalar(pt: &[[u64; 6]; 3], k: &[u64; 6]) -> [[u64; 6]; 3] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512 IFMA.
        unsafe { p::p384_mul_scalar(pt, k) }
    }
}

// x86-64: the sixteen-block AVX-512 ChaCha20 keystream and the four-lane AVX2
// Poly1305. Compiled to be read, never run: they need AVX-512F and AVX2.
#[cfg(target_arch = "x86_64")]
mod x86_chacha {
    use ic_cipher::ct_probes as p;

    /// # Safety
    /// Requires AVX-512F.
    #[no_mangle]
    pub unsafe fn ct_chacha20_zmm_group(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        data: &mut [u8; 1024],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F.
        unsafe { p::chacha20_zmm_group(key, nonce, counter, data) }
    }

    /// # Safety
    /// Requires AVX-512F.
    #[no_mangle]
    pub unsafe fn ct_chacha20_zmm_groups2(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        data: &mut [u8; 2048],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F.
        unsafe { p::chacha20_zmm_groups2(key, nonce, counter, data) }
    }

    /// # Safety
    /// Requires AVX-512F and AVX-512 IFMA.
    #[no_mangle]
    pub unsafe fn ct_poly1305_ifma(
        acc: &[u32; 5],
        r: &[u32; 5],
        powers: &[[u32; 5]; 3],
        data: &[u8; 512],
    ) -> [u64; 5] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F and AVX-512 IFMA.
        unsafe { p::poly1305_ifma(acc, r, powers, data) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_poly1305_avx2_step(
        h: &[[u64; 4]; 5],
        r4: &[u32; 5],
        blocks: &[u8; 64],
    ) -> [[u64; 4]; 5] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::poly1305_avx2_step(h, r4, blocks) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_poly1305_avx2_finish(h: &[[u64; 4]; 5], powers: &[[u32; 5]; 4]) -> [u64; 5] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::poly1305_avx2_finish(h, powers) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_chacha20_avx2_pair(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        out: &mut [u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::chacha20_avx2_pair(key, nonce, counter, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_chacha20_avx2_two_pairs(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        out: &mut [u8; 256],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::chacha20_avx2_two_pairs(key, nonce, counter, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_chacha20_avx2_eight_blocks(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        out: &mut [u8; 512],
        ws: &mut p::Ws8,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::chacha20_avx2_eight_blocks(key, nonce, counter, out, ws) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_chacha20_avx2_eight_blocks_mac(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        out: &mut [u8; 512],
        mac: &[u8; 512],
        ws: &mut p::Ws8,
        poly: &mut p::Poly64,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::chacha20_avx2_eight_blocks_mac(key, nonce, counter, out, mac, ws, poly) }
    }

    /// # Safety
    /// Requires AVX-512F and AVX-512VL.
    #[no_mangle]
    pub unsafe fn ct_chacha20_short_pair_vl(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        block1: &mut [u8; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F and AVX-512VL.
        unsafe { p::chacha20_short_pair_vl(key, nonce, poly_key, block1) }
    }

    /// # Safety
    /// Requires AVX-512F and AVX-512VL.
    #[no_mangle]
    pub unsafe fn ct_chacha20_short_pair_vl_xor(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        block1: &mut [u8; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F and AVX-512VL.
        unsafe { p::chacha20_short_pair_vl_xor(key, nonce, poly_key, block1) }
    }

    /// # Safety
    /// Requires AVX-512F.
    #[no_mangle]
    pub unsafe fn ct_chacha20_short_quad(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        stream: &mut [u8; 192],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F.
        unsafe { p::chacha20_short_quad(key, nonce, poly_key, stream) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_chacha20_avx2_short_pair(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        block1: &mut [u8; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::chacha20_avx2_short_pair(key, nonce, poly_key, block1) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_chacha20_avx2_short_pair_xor(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        block1: &mut [u8; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::chacha20_avx2_short_pair_xor(key, nonce, poly_key, block1) }
    }

    #[no_mangle]
    pub fn ct_poly1305_short(key: &[u8; 32], aad: &[u8; 13], ct: &[u8; 64]) -> [u8; 16] {
        p::poly1305_short(key, aad, ct)
    }
}

// x86-64: HMAC-SHA256's SHA-NI compositions, which hold key-derived chaining
// values: the two key-pad blocks together, and the inner hash's last blocks
// with the outer block built from its digest in registers, here over one
// whole block and one padding block. Compiled to be read, never run.
#[cfg(target_arch = "x86_64")]
mod x86_hmac {
    use ic_hash::ct_probes as h;

    /// # Safety
    /// Requires SHA-NI and SSE4.1.
    #[no_mangle]
    pub unsafe fn ct_hmac_sha256_pads(inner: &mut [u32; 8], outer: &mut [u32; 8], ipad: &[u8; 64]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires SHA-NI and SSE4.1.
        unsafe { h::hmac_sha256_pads(inner, outer, ipad) }
    }

    /// # Safety
    /// Requires SHA-NI and SSE4.1.
    #[no_mangle]
    pub unsafe fn ct_hmac_sha256_tail(
        inner: &[u32; 8],
        block: &[u8; 64],
        tail: &[u8; 64],
        outer: &mut [u32; 8],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires SHA-NI and SSE4.1.
        unsafe { h::hmac_sha256_tail(inner, block, tail, outer) }
    }
}

// x86-64: Keccak-f[1600] over eight interleaved states, one block of assembly
// on thirty-one `zmm` registers (`ic_hash::sha3::zmm`, generated). ML-KEM
// runs it over secret noise seeds and secret inputs to H, J and G. Compiled to
// be read, never run: it needs AVX-512F.
#[cfg(target_arch = "x86_64")]
mod x86_keccak {
    /// # Safety
    /// Requires AVX-512F.
    #[no_mangle]
    pub unsafe fn ct_keccak_x8_permute(state: &mut [[u64; 8]; 25]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F.
        unsafe { ic_hash::sha3_ct_probes::keccak_x8_permute(state) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_keccak_x4_permute(state: &mut [[u64; 4]; 25]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { ic_hash::sha3_ct_probes::keccak_x4_permute(state) }
    }

    /// # Safety
    /// Requires AVX2, AVX-512F and AVX-512VL.
    #[no_mangle]
    pub unsafe fn ct_keccak_x4_permute_avx512vl(state: &mut [[u64; 4]; 25]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, AVX-512F and AVX-512VL.
        unsafe { ic_hash::sha3_ct_probes::keccak_x4_permute_avx512vl(state) }
    }
}

// x86-64: BLAKE3 over eight whole chunks, or eight parent nodes, one per lane,
// each one block of assembly on the sixteen `ymm` registers
// (`ic_hash::blake3::avx2`, generated). Keyed BLAKE3 and its key derivation
// carry the key through every compression.
#[cfg(target_arch = "x86_64")]
mod x86_blake3 {
    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_blake3_hash8(
        input: &[u8; 8192],
        key: &[u32; 8],
        counter: u64,
        flags: u32,
        out: &mut [[u32; 8]; 8],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { ic_hash::blake3::ct_probes::blake3_hash8(input, key, counter, flags, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_blake3_parents8(
        children: &[[u32; 8]; 16],
        key: &[u32; 8],
        flags: u32,
        out: &mut [[u32; 8]; 8],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { ic_hash::blake3::ct_probes::blake3_parents8(children, key, flags, out) }
    }
}

// RSA's Montgomery products at 2048 bits: the portable CIOS product on every
// target, and on x86-64 the MULX/ADCX/ADOX product and the AVX-512 IFMA
// almost-Montgomery product. Their loops run over the public width; on x86-64
// check-ct.py excuses those loops' branches by rule, per probe, up to a ceiling.
#[no_mangle]
pub fn ct_rsa_cios_2048(
    a: &[u64; 32],
    b: &[u64; 32],
    n: &[u64; 32],
    n0inv: u64,
    out: &mut [u64; 32],
) {
    ic_rsa::ct_probes::cios_2048(a, b, n, n0inv, out)
}

// The same product at 8192 bits, 128 words: what an RSA-8192 modulus takes
// without MULX/ADX.
#[no_mangle]
pub fn ct_rsa_cios_8192(
    a: &[u64; 128],
    b: &[u64; 128],
    n: &[u64; 128],
    n0inv: u64,
    out: &mut [u64; 128],
) {
    ic_rsa::ct_probes::cios_8192(a, b, n, n0inv, out)
}

#[cfg(target_arch = "x86_64")]
mod x86_rsa {
    use ic_rsa::ct_probes::x86 as p;
    use ic_rsa::uint::{Modulus, Uint};

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_adx_mont_mul_2048(
        a: &[u64; 32],
        b: &[u64; 32],
        n: &[u64; 32],
        n0inv: u64,
        out: &mut [u64; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { p::adx_mont_mul_2048(a, b, n, n0inv, out) }
    }

    /// Compiled to be read, never run: it needs AVX-512F, IFMA and BMI2.
    #[no_mangle]
    pub fn ct_rsa_ifma_amm_2048(
        ctx: &mut p::IfmaCtx,
        a: &[u64; 40],
        b: &[u64; 40],
        out: &mut [u64; 40],
    ) {
        p::ifma_amm_2048(ctx, a, b, out)
    }

    // The whole IFMA exponentiation, modulus, base and secret exponent to the
    // reduced result, at 1024 bits (RSA-2048's primes) and 2048 bits (its
    // modulus). The exponent length is an argument, as it is to `pow`.

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_adx_mont_sqr_2048(
        a: &[u64; 32],
        n: &[u64; 32],
        n0inv: u64,
        out: &mut [u64; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { p::adx_mont_sqr_2048(a, n, n0inv, out) }
    }

    // The four straight-line pieces of the 2048-bit MULX/ADX Karatsuba and
    // reduction, each on its own, so each can be stated on its arguments: the
    // absolute difference, the middle term added or subtracted, the middle
    // term of the square, and the final conditional subtraction.
    #[no_mangle]
    pub fn ct_rsa_abs_diff_16(z: &mut [u64; 16], x: &[u64; 16], y: &[u64; 16]) -> u64 {
        p::abs_diff_16(z, x, y)
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_kara_mid(t: &mut [u64; 64], q: &mut [u64; 32], m: u64) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { p::kara_mid(t, q, m) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_kara_mid_sub(t: &mut [u64; 64], q: &mut [u64; 32]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { p::kara_mid_sub(t, q) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_mul_16(z: &mut [u64; 32], a: &[u64; 16], b: &[u64; 16]) {
        // SAFETY: forwards the `# Safety` precondition of `mul_16`, which requires
        // BMI2 and ADX.
        unsafe { p::mul_16(z, a, b) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_sqr_16(z: &mut [u64; 32], a: &[u64; 16]) {
        // SAFETY: forwards the `# Safety` precondition of `sqr_16`, which requires
        // BMI2 and ADX.
        unsafe { p::sqr_16(z, a) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_redc_block_2048(
        z: &mut [u64; 40],
        n: &[u64; 32],
        n0inv: u64,
        carry: u64,
    ) -> u64 {
        // SAFETY: forwards the `# Safety` precondition of `redc_block_2048`,
        // which requires BMI2 and ADX.
        unsafe { p::redc_block_2048(z, n, n0inv, carry) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_redc_2048(t: &mut [u64; 65], n: &[u64; 32], n0inv: u64) {
        // SAFETY: forwards the `# Safety` precondition of `redc_2048`, which
        // requires BMI2 and ADX.
        unsafe { p::redc_2048(t, n, n0inv) }
    }

    #[no_mangle]
    pub fn ct_rsa_finish_2048(out: &mut [u64; 32], r: &[u64; 32], top: u64, n: &[u64; 32]) {
        p::finish_2048(out, r, top, n)
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_adx_mont_mul_1536(
        a: &[u64; 24],
        b: &[u64; 24],
        n: &[u64; 24],
        n0inv: u64,
        out: &mut [u64; 24],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { p::adx_mont_mul_1536(a, b, n, n0inv, out) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_adx_mont_sqr_1536(
        a: &[u64; 24],
        n: &[u64; 24],
        n0inv: u64,
        out: &mut [u64; 24],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { p::adx_mont_sqr_1536(a, n, n0inv, out) }
    }

    // The exponentiation's table read on AVX2, from the five-bit window's 32
    // entries at each width an RSA prime has: the masks from the secret
    // digit, then every entry read whole into the accumulators.

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_rsa_select32_avx2_1024(
        table: &[[u64; 64]; 32],
        digit: u64,
        out: &mut [u64; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::select32_avx2_1024(table, digit, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_rsa_select32_avx2_1536(
        table: &[[u64; 64]; 32],
        digit: u64,
        out: &mut [u64; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::select32_avx2_1536(table, digit, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_rsa_select32_avx2_2048(
        table: &[[u64; 64]; 32],
        digit: u64,
        out: &mut [u64; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::select32_avx2_2048(table, digit, out) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_adx_mont_mul_1024(
        a: &[u64; 16],
        b: &[u64; 16],
        n: &[u64; 16],
        n0inv: u64,
        out: &mut [u64; 16],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { p::adx_mont_mul_1024(a, b, n, n0inv, out) }
    }

    /// # Safety
    /// Requires BMI2 and ADX.
    #[no_mangle]
    pub unsafe fn ct_rsa_adx_mont_sqr_1024(
        a: &[u64; 16],
        n: &[u64; 16],
        n0inv: u64,
        out: &mut [u64; 16],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires BMI2 and ADX.
        unsafe { p::adx_mont_sqr_1024(a, n, n0inv, out) }
    }

    /// # Safety
    /// Requires AVX-512F, IFMA and BMI2.
    #[no_mangle]
    pub unsafe fn ct_rsa_ifma_pow_1024(
        m: &Modulus,
        base: &Uint,
        exp: &Uint,
        exp_bits: usize,
        out: &mut [u64; 24],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, IFMA and BMI2.
        unsafe { p::ifma_pow_1024(m, base, exp, exp_bits, out) }
    }

    /// # Safety
    /// Requires AVX-512F, IFMA and BMI2.
    #[no_mangle]
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn ct_rsa_ifma_pow2_1024(
        m0: &Modulus,
        m1: &Modulus,
        base0: &Uint,
        base1: &Uint,
        exp0: &Uint,
        exp1: &Uint,
        exp_bits: usize,
        out0: &mut [u64; 24],
        out1: &mut [u64; 24],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, IFMA and BMI2.
        unsafe { p::ifma_pow2_1024(m0, m1, base0, base1, exp0, exp1, exp_bits, out0, out1) }
    }

    /// # Safety
    /// Requires AVX-512F, IFMA and BMI2.
    #[no_mangle]
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn ct_rsa_ifma_pow2_1536(
        m0: &Modulus,
        m1: &Modulus,
        base0: &Uint,
        base1: &Uint,
        exp0: &Uint,
        exp1: &Uint,
        exp_bits: usize,
        out0: &mut [u64; 32],
        out1: &mut [u64; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, IFMA and BMI2.
        unsafe { p::ifma_pow2_1536(m0, m1, base0, base1, exp0, exp1, exp_bits, out0, out1) }
    }

    /// # Safety
    /// Requires AVX-512F, IFMA and BMI2.
    #[no_mangle]
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn ct_rsa_ifma_pow2_2048(
        m0: &Modulus,
        m1: &Modulus,
        base0: &Uint,
        base1: &Uint,
        exp0: &Uint,
        exp1: &Uint,
        exp_bits: usize,
        out0: &mut [u64; 40],
        out1: &mut [u64; 40],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, IFMA and BMI2.
        unsafe { p::ifma_pow2_2048(m0, m1, base0, base1, exp0, exp1, exp_bits, out0, out1) }
    }

    /// # Safety
    /// Requires AVX-512F, IFMA and BMI2.
    #[no_mangle]
    pub unsafe fn ct_rsa_ifma_pow_1536(
        m: &Modulus,
        base: &Uint,
        exp: &Uint,
        exp_bits: usize,
        out: &mut [u64; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, IFMA and BMI2.
        unsafe { p::ifma_pow_1536(m, base, exp, exp_bits, out) }
    }

    /// # Safety
    /// Requires AVX-512F, IFMA and BMI2.
    #[no_mangle]
    pub unsafe fn ct_rsa_ifma_pow_2048(
        m: &Modulus,
        base: &Uint,
        exp: &Uint,
        exp_bits: usize,
        out: &mut [u64; 40],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, IFMA and BMI2.
        unsafe { p::ifma_pow_2048(m, base, exp, exp_bits, out) }
    }
}

// x86-64: AES-GCM's eight-block (AES-NI, PCLMULQDQ) and sixteen-block (VAES,
// VPCLMULQDQ on ymm) loops at AES-256, sealing and opening a fixed three
// groups, one group alone, and the twist of a power of H. Compiled to be
// read, never run. The loops' back edges are excused by the counter-loop
// rule, one per probe that loops.
// x86-64: the vector-register clear (`ic_core::vregs::Wipe`) that ML-KEM
// holds across each whole key generation, encapsulation and decapsulation
// (`mcdt_and_wipe`), constructed and dropped and nothing else. Its paths are
// chosen at run time from the cached CPUID answers: with AVX-512F, the
// `zmm16`..`zmm31` and `k1`..`k7` clear and then `vzeroall`; with AVX alone,
// `vzeroall`; without AVX, an `xorps` of each of `xmm0`..`xmm15`. Where the
// build lacks AVX-512F the first is a call to
// `ic_core::vregs::clear_avx512_undeclared`, never inlined, which
// `check-ct.py` follows (X86_WIPED_ALL); with it, the clear is all inline.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub fn ct_vregs_wipe() {
    drop(ic_core::vregs::Wipe::new());
}

// x86-64: ML-KEM's AVX2 routines that see secrets. Compiled to be read, never
// run.
#[cfg(target_arch = "x86_64")]
mod x86_mlkem {
    use ic_mlkem::ct_probes as k;

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_ntt(c: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::ntt(c) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_inv_ntt(c: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::inv_ntt(c) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_basemul_add(acc: &mut [i16; 256], a: &[i16; 256], b: &[i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::basemul_add(acc, a, b) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_compress_1(c: &[i16; 256], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::compress_1(c, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_compress_11(c: &[i16; 256], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::compress_11(c, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_decode12(bytes: &[u8; 384], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::decode12(bytes, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_cbd2(bytes: &[u8; 128], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::cbd2(bytes, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_normalize(c: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::normalize(c) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_to_mont(c: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::to_mont(c) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_add_assign(a: &mut [i16; 256], b: &[i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::add_assign(a, b) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_reduce(c: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::reduce(c) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_sub_assign(a: &mut [i16; 256], b: &[i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::sub_assign(a, b) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_decode_decompress_1(bytes: &[u8; 32], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::decode_decompress_1(bytes, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_decode_decompress_4(bytes: &[u8; 128], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::decode_decompress_4(bytes, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_decode_decompress_5(bytes: &[u8; 160], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::decode_decompress_5(bytes, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_decode_decompress_10(bytes: &[u8; 320], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::decode_decompress_10(bytes, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_decode_decompress_11(bytes: &[u8; 352], out: &mut [i16; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::decode_decompress_11(bytes, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_byte_encode_4(c: &[i16; 256], out: &mut [u8; 128]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::byte_encode_4(c, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_byte_encode_5(c: &[i16; 256], out: &mut [u8; 160]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::byte_encode_5(c, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_byte_encode_10(c: &[i16; 256], out: &mut [u8; 320]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::byte_encode_10(c, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_byte_encode_11(c: &[i16; 256], out: &mut [u8; 352]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::byte_encode_11(c, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mlkem_avx2_byte_encode_12(c: &[i16; 256], out: &mut [u8; 384]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { k::byte_encode_12(c, out) }
    }
}

// x86-64: ML-DSA's AVX2 routines, all of which see secrets in signing.
// Compiled to be read, never run.
#[cfg(target_arch = "x86_64")]
mod x86_mldsa {
    use ic_mldsa::ct_probes as d;

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_ntt(c: &mut [i32; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::ntt(c) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_inv_ntt(c: &mut [i32; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::inv_ntt(c) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_pointwise(out: &mut [i32; 256], a: &[i32; 256], b: &[i32; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::pointwise(out, a, b) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_pointwise_acc(
        acc: &mut [i32; 256],
        a: &[i32; 256],
        b: &[i32; 256],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::pointwise_acc(acc, a, b) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_reduce(c: &mut [i32; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::reduce(c) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_w1_32(w: &mut [i32; 256], w1: &mut [i32; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::w1_32(w, w1) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_w1_88(w: &mut [i32; 256], w1: &mut [i32; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::w1_88(w, w1) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_z(z: &mut [i32; 256], cs1: &[i32; 256], f: &mut [i32; 8], k: i32) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::z(z, cs1, f, k) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_r0_32(
        w: &mut [i32; 256],
        cs2: &[i32; 256],
        f: &mut [i32; 8],
        k: i32,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::r0_32(w, cs2, f, k) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_r0_88(
        w: &mut [i32; 256],
        cs2: &[i32; 256],
        f: &mut [i32; 8],
        k: i32,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::r0_88(w, cs2, f, k) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_hint_32(
        h: &mut [i32; 256],
        ct0: &[i32; 256],
        w: &[i32; 256],
        f: &mut [i32; 8],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::hint_32(h, ct0, w, f) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_mldsa_avx2_hint_88(
        h: &mut [i32; 256],
        ct0: &[i32; 256],
        w: &[i32; 256],
        f: &mut [i32; 8],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { d::hint_88(h, ct0, w, f) }
    }
}

// x86-64: P-256's generator table scan and SHA-512's compression, on AVX2.
// Compiled to be read, never run.
#[cfg(target_arch = "x86_64")]
mod x86_avx2_gaps {
    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_p256_scan_avx2(
        out: &mut [u64; 8],
        entries: &[[u64; 8]; 32],
        masks: &[u64; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { ic_ec::ct_probes::p256_scan_avx2(out, entries, masks) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_sha512_avx2_compress(h: &mut [u64; 8], w: &mut [u64; 80], block: &[u8; 128]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { ic_hash::ct_probes::sha512_avx2_compress(h, w, block) }
    }

    /// # Safety
    /// Requires AVX2, BMI1 and BMI2.
    #[no_mangle]
    pub unsafe fn ct_sha512_avx2_bmi2_compress(
        h: &mut [u64; 8],
        w: &mut [u64; 80],
        block: &[u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, BMI1 and BMI2.
        unsafe { ic_hash::ct_probes::sha512_avx2_bmi2_compress(h, w, block) }
    }

    /// # Safety
    /// Requires AVX2, BMI1 and BMI2.
    #[no_mangle]
    pub unsafe fn ct_sha512_avx2_bmi2_compress2(h: &mut [u64; 8], blocks: &[u8; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, BMI1 and BMI2.
        unsafe { ic_hash::ct_probes::sha512_avx2_bmi2_compress2(h, blocks) }
    }

    /// # Safety
    /// Requires AVX2, BMI1 and BMI2.
    #[no_mangle]
    pub unsafe fn ct_sha512_digest_bmi2(h: &mut [u64; 8], data: &[u8; 64]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, BMI1 and BMI2.
        unsafe { ic_hash::ct_probes::sha512_digest_bmi2(h, data) }
    }

    /// # Safety
    /// Requires AVX2, BMI1 and BMI2.
    #[no_mangle]
    pub unsafe fn ct_hmac_sha512_one_shot_bmi2(
        inner_h: &mut [u64; 8],
        outer_h: &mut [u64; 8],
        ipad: &[u8; 128],
        data: &[u8; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, BMI1 and BMI2.
        unsafe { ic_hash::ct_probes::hmac_sha512_one_shot_bmi2(inner_h, outer_h, ipad, data) }
    }

    /// # Safety
    /// Requires AVX2, BMI1 and BMI2.
    #[no_mangle]
    pub unsafe fn ct_hmac_sha512_finish_bmi2(
        inner_h: &mut [u64; 8],
        tail: &[u8; 64],
        total_len: u64,
        outer_h: &mut [u64; 8],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, BMI1 and BMI2.
        unsafe { ic_hash::ct_probes::hmac_sha512_finish_bmi2(inner_h, tail, total_len, outer_h) }
    }
}

// x86-64: Argon2's compression function on AVX2, writing and XORing. Compiled
// to be read, never run. `ic-kdf` needs `alloc` for what surrounds it, so the
// link needs an allocator; nothing here calls one, and this one only refuses.
#[cfg(target_arch = "x86_64")]
mod x86_argon2 {
    use core::alloc::{GlobalAlloc, Layout};
    use ic_kdf::argon2::{ct_probes as p, Block};

    struct Refuse;

    // SAFETY: a null return is how an allocator reports failure, and `dealloc`
    // is never reached, since nothing was ever allocated.
    unsafe impl GlobalAlloc for Refuse {
        /// # Safety
        /// As `GlobalAlloc::alloc`; this touches nothing and returns null.
        unsafe fn alloc(&self, _: Layout) -> *mut u8 {
            core::ptr::null_mut()
        }
        /// # Safety
        /// As `GlobalAlloc::dealloc`; this touches nothing.
        unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
    }

    #[global_allocator]
    static ALLOCATOR: Refuse = Refuse;

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_argon2_avx2_compress(x: &Block, y: &Block, out: &mut Block) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::compress(x, y, out) }
    }

    /// # Safety
    /// Requires AVX2.
    #[no_mangle]
    pub unsafe fn ct_argon2_avx2_compress_xor(x: &Block, y: &Block, out: &mut Block) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2.
        unsafe { p::compress_xor(x, y, out) }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_aesni {
    use ic_cipher::ct_probes as p;

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes128_aesni_expand(key: &[u8; 16], keys: &mut p::AesniKeys) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes128_aesni_expand(key, keys) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes192_aesni_expand(key: &[u8; 24], keys: &mut p::AesniKeys) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes192_aesni_expand(key, keys) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_expand(key: &[u8; 32], keys: &mut p::AesniKeys) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_expand(key, keys) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_encrypt(round_keys: &[u8; 240], block: &mut [u8; 16]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_encrypt(round_keys, block) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_decrypt(round_keys: &[u8; 240], block: &mut [u8; 16]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_decrypt(round_keys, block) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_encrypt8(round_keys: &[u8; 240], data: &mut [u8; 128]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_encrypt8(round_keys, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_ctr8(
        round_keys: &[u8; 240],
        counter: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_ctr8(round_keys, counter, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_decrypt8(round_keys: &[u8; 240], data: &mut [u8; 128]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_decrypt8(round_keys, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_cbc_decrypt8(
        round_keys: &[u8; 240],
        chain: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_cbc_decrypt8(round_keys, chain, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_cbc_encrypt4(
        round_keys: &[u8; 240],
        chain: &mut [u8; 16],
        data: &mut [u8; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_cbc_encrypt4(round_keys, chain, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_cbc_mac4(
        round_keys: &[u8; 240],
        chain: &mut [u8; 16],
        data: &[u8; 64],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_cbc_mac4(round_keys, chain, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_ctr128_8(
        round_keys: &[u8; 240],
        counter: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_ctr128_8(round_keys, counter, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_xts8_encrypt(
        round_keys: &[u8; 240],
        tweak: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_xts8_encrypt(round_keys, tweak, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_xts8_decrypt(
        round_keys: &[u8; 240],
        tweak: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_xts8_decrypt(round_keys, tweak, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_ocb8_encrypt(
        round_keys: &[u8; 240],
        offset: &mut [u8; 16],
        checksum: &mut [u8; 16],
        l: &[[u8; 16]; 64],
        data: &mut [u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_ocb8_encrypt(round_keys, offset, checksum, l, data) }
    }

    /// # Safety
    /// Requires AES-NI.
    #[no_mangle]
    pub unsafe fn ct_aes256_aesni_ocb8_decrypt(
        round_keys: &[u8; 240],
        offset: &mut [u8; 16],
        checksum: &mut [u8; 16],
        l: &[[u8; 16]; 64],
        data: &mut [u8; 128],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI.
        unsafe { p::aes256_aesni_ocb8_decrypt(round_keys, offset, checksum, l, data) }
    }

    /// # Safety
    /// Requires PCLMULQDQ and SSSE3.
    #[no_mangle]
    pub unsafe fn ct_polyval_clmul_absorb8(
        acc: &mut [u8; 16],
        powers: &[[u8; 16]; 8],
        blocks: &[u8; 384],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires PCLMULQDQ and SSSE3.
        unsafe { p::polyval_clmul_absorb8(acc, powers, blocks) }
    }

    /// # Safety
    /// Requires PCLMULQDQ and SSSE3.
    #[no_mangle]
    pub unsafe fn ct_polyval_clmul_mul(acc: &mut [u8; 16], block: &[u8; 16], h: &[u8; 16]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires PCLMULQDQ and SSSE3.
        unsafe { p::polyval_clmul_mul(acc, block, h) }
    }

    /// # Safety
    /// Requires AES-NI, PCLMULQDQ and SSSE3.
    #[no_mangle]
    pub unsafe fn ct_gcm_short_seal(
        round_keys: &[u8; 240],
        hk: &p::GcmKey,
        j0: &[u8; 16],
        aad: &[u8; 13],
        data: &mut [u8; 31],
    ) -> [u8; 16] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI, PCLMULQDQ and SSSE3.
        unsafe { p::gcm_short_seal(round_keys, hk, j0, aad, data) }
    }

    /// # Safety
    /// Requires AES-NI, PCLMULQDQ and SSSE3.
    #[no_mangle]
    pub unsafe fn ct_gcm_short_open(
        round_keys: &[u8; 240],
        hk: &p::GcmKey,
        j0: &[u8; 16],
        aad: &[u8; 13],
        data: &mut [u8; 31],
    ) -> [u8; 16] {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI, PCLMULQDQ and SSSE3.
        unsafe { p::gcm_short_open(round_keys, hk, j0, aad, data) }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_vaes_modes {
    use core::arch::x86_64::__m128i;
    use ic_cipher::ct_probes as p;

    /// # Safety
    /// Requires AVX-512F, AVX-512BW and VAES.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_ctr(data: &mut [u8; 1024], rk: &[__m128i; 15], ctr: &[u8; 16]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW and VAES.
        unsafe { p::aes256_vaes512_ctr(data, rk, ctr) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW and VAES.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_ctr_le32(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        ctr: &[u8; 16],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW and VAES.
        unsafe { p::aes256_vaes512_ctr_le32(data, rk, ctr) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_xts_encrypt(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        tweak: &mut [u8; 16],
        scratch: &mut p::XtsScratch,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
        unsafe { p::aes256_vaes512_xts_encrypt(data, rk, tweak, scratch) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_xts_decrypt(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        tweak: &mut [u8; 16],
        scratch: &mut p::XtsScratch,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
        unsafe { p::aes256_vaes512_xts_decrypt(data, rk, tweak, scratch) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW and VAES.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_cbc_decrypt(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        chain: &mut [u8; 16],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW and VAES.
        unsafe { p::aes256_vaes512_cbc_decrypt(data, rk, chain) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_polyval_vpclmul512(
        data: &[u8; 512],
        acc: &mut [u8; 16],
        pw: &p::PolyvalPowers,
        pk: &p::PolyvalPowers,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW and VPCLMULQDQ.
        unsafe { p::polyval_vpclmul512(data, acc, pw, pk) }
    }

    // One group each, the count the constant 1: a fixed trip count for a
    // proof that has no loop invariant yet. The same asm block as the
    // two-group siblings above.

    /// # Safety
    /// Requires AVX-512F, AVX-512BW and VAES.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_ctr_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        ctr: &[u8; 16],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW and VAES.
        unsafe { p::aes256_vaes512_ctr_g1(data, rk, ctr) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW and VAES.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_ctr_le32_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        ctr: &[u8; 16],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW and VAES.
        unsafe { p::aes256_vaes512_ctr_le32_g1(data, rk, ctr) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_xts_encrypt_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        tweak: &mut [u8; 16],
        scratch: &mut p::XtsScratch,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
        unsafe { p::aes256_vaes512_xts_encrypt_g1(data, rk, tweak, scratch) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_xts_decrypt_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        tweak: &mut [u8; 16],
        scratch: &mut p::XtsScratch,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
        unsafe { p::aes256_vaes512_xts_decrypt_g1(data, rk, tweak, scratch) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW and VAES.
    #[no_mangle]
    pub unsafe fn ct_aes256_vaes512_cbc_decrypt_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        chain: &mut [u8; 16],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW and VAES.
        unsafe { p::aes256_vaes512_cbc_decrypt_g1(data, rk, chain) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_polyval_vpclmul512_g1(
        data: &[u8; 256],
        acc: &mut [u8; 16],
        pw: &p::PolyvalPowers,
        pk: &p::PolyvalPowers,
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW and VPCLMULQDQ.
        unsafe { p::polyval_vpclmul512_g1(data, acc, pw, pk) }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_gcm {
    use core::arch::x86_64::__m128i;
    use ic_cipher::ct_probes as p;

    /// # Safety
    /// Requires AES-NI, PCLMULQDQ and SSSE3.
    #[no_mangle]
    pub unsafe fn ct_gcm_clmul8_seal(
        data: &mut [u8; 384],
        rk: &[__m128i; 15],
        pw: &p::Powers,
        pk: &p::Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI, PCLMULQDQ and SSSE3.
        unsafe { p::gcm_clmul8_seal(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AES-NI, PCLMULQDQ and SSSE3.
    #[no_mangle]
    pub unsafe fn ct_gcm_clmul8_open(
        data: &mut [u8; 384],
        rk: &[__m128i; 15],
        pw: &p::Powers,
        pk: &p::Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI, PCLMULQDQ and SSSE3.
        unsafe { p::gcm_clmul8_open(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AES-NI, PCLMULQDQ and SSSE3.
    #[no_mangle]
    pub unsafe fn ct_gcm_clmul8_group(
        data: &mut [u8; 128],
        rk: &[__m128i; 15],
        pw: &p::Powers,
        pk: &p::Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AES-NI, PCLMULQDQ and SSSE3.
        unsafe { p::gcm_clmul8_group(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AVX2, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_gcm_vaes256_seal(
        data: &mut [u8; 768],
        rk: &[__m128i; 15],
        pw: &p::Powers,
        pk: &p::Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, VAES and VPCLMULQDQ.
        unsafe { p::gcm_vaes256_seal(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AVX2, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_gcm_vaes256_open(
        data: &mut [u8; 768],
        rk: &[__m128i; 15],
        pw: &p::Powers,
        pk: &p::Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, VAES and VPCLMULQDQ.
        unsafe { p::gcm_vaes256_open(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AVX2, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_gcm_vaes256_group(
        data: &mut [u8; 256],
        rk: &[__m128i; 15],
        pw: &p::Powers,
        pk: &p::Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX2, VAES and VPCLMULQDQ.
        unsafe { p::gcm_vaes256_group(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_gcm_vaes512_seal(
        data: &mut [u8; 768],
        rk: &[__m128i; 15],
        pw: &p::ZmmPowers,
        pk: &p::ZmmPowers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
        unsafe { p::gcm_vaes512_seal(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_gcm_vaes512_open(
        data: &mut [u8; 768],
        rk: &[__m128i; 15],
        pw: &p::ZmmPowers,
        pk: &p::ZmmPowers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
        unsafe { p::gcm_vaes512_open(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_gcm_vaes512x32_seal(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        pw: &p::ZmmPowers32,
        pk: &p::ZmmPowers32,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
        unsafe { p::gcm_vaes512x32_seal(data, rk, pw, pk, st) }
    }

    /// # Safety
    /// Requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    #[no_mangle]
    pub unsafe fn ct_gcm_vaes512x32_open(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        pw: &p::ZmmPowers32,
        pk: &p::ZmmPowers32,
        st: &mut [u8; 32],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
        unsafe { p::gcm_vaes512x32_open(data, rk, pw, pk, st) }
    }

    #[no_mangle]
    pub fn ct_gcm_twist(h: &[u8; 16]) -> [u8; 16] {
        p::gcm_twist(h)
    }
}

// aarch64: the ARMv8 AES backend at AES-256 (one block each way and a batch
// of four, each after loading the key: the decryption probe is the one that
// derives the inverse cipher's keys), the PMULL GHASH multiply and its
// eight-block absorb over three groups, and SHA-256 compression over four
// blocks and SHA-512 over two. Compiled to be read, never run. Their loops' branches are excused
// by the AArch64 counter-loop rule, per probe, up to AARCH64_EXCUSE_CEILINGS.
#[cfg(target_arch = "aarch64")]
mod armv8 {
    use ic_cipher::ct_probes as c;
    use ic_hash::ct_probes as h;

    /// # Safety
    /// Requires the AES instructions.
    #[no_mangle]
    pub unsafe fn ct_aes256_armv8_encrypt(round_keys: &[u8; 240], block: &mut [u8; 16]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires the AES instructions.
        unsafe { c::aes256_armv8_encrypt(round_keys, block) }
    }

    /// # Safety
    /// Requires the AES instructions.
    #[no_mangle]
    pub unsafe fn ct_aes256_armv8_decrypt(round_keys: &[u8; 240], block: &mut [u8; 16]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires the AES instructions.
        unsafe { c::aes256_armv8_decrypt(round_keys, block) }
    }

    /// # Safety
    /// Requires the AES instructions.
    #[no_mangle]
    pub unsafe fn ct_aes256_armv8_encrypt4(round_keys: &[u8; 240], data: &mut [u8; 64]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires the AES instructions.
        unsafe { c::aes256_armv8_encrypt4(round_keys, data) }
    }

    /// # Safety
    /// Requires PMULL.
    #[no_mangle]
    pub unsafe fn ct_ghash_pmull_mul(x: &mut [u8; 16], hk: &[u8; 16]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires PMULL.
        unsafe { c::ghash_pmull_mul(x, hk) }
    }

    /// # Safety
    /// Requires PMULL.
    #[no_mangle]
    pub unsafe fn ct_ghash_pmull_absorb8(
        acc: &mut [u8; 16],
        powers: &[[u8; 16]; 8],
        blocks: &[u8; 384],
    ) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires PMULL.
        unsafe { c::ghash_pmull_absorb8(acc, powers, blocks) }
    }

    /// # Safety
    /// Requires the SHA-256 instructions.
    #[no_mangle]
    pub unsafe fn ct_sha256_armv8_compress(state: &mut [u32; 8], blocks: &[u8; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires the SHA-256 instructions.
        unsafe { h::sha256_armv8_compress(state, blocks) }
    }

    /// # Safety
    /// Requires the SHA-512 instructions.
    #[no_mangle]
    pub unsafe fn ct_sha512_armv8_compress(state: &mut [u64; 8], blocks: &[u8; 256]) {
        // SAFETY: forwards the `# Safety` precondition of the function above, which
        // requires the SHA-512 instructions.
        unsafe { h::sha512_armv8_compress(state, blocks) }
    }
}
