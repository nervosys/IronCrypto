#!/usr/bin/env python3
"""Reject control flow and division in narrowly scoped, fixed-parameter probes,
and on x86-64 the vector sign-mask moves (`movmskps`, `pmovmskb` and kin).

This is a compiler regression gate, not a proof of constant time. It examines
LTO output from the real library, rejects unresolved calls, and requires every
expected symbol. See docs/CONSTANT_TIME.md for coverage and limitations.
"""

import argparse
import collections
import functools
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parent.parent
# The harness, and the working directory of every cargo and rustc this file
# starts: rustup takes the toolchain from a rust-toolchain.toml in the current
# directory, not from --manifest-path, and the probe build's compiler is pinned
# in this directory's (docs/CONSTANT_TIME.md, "The pinned compiler").
HARNESS = ROOT / "scripts/ct-audit"
TARGETS = (
    "x86_64-unknown-linux-gnu",
    "thumbv6m-none-eabi",
    "thumbv7em-none-eabihf",
    "riscv32imac-unknown-none-elf",
    "aarch64-unknown-linux-gnu",
    # The phones (docs/PLATFORMS.md). Each is its own compilation, read on its
    # own, not assumed to match linux-gnu: the iOS targets start from Apple
    # cores with AES and SHA-2 in the baseline and reserve x18, x86-64 Android
    # has SSE4.2 and POPCNT in its baseline, and the code differs with them.
    # The iOS ones emit Mach-O assembly, which `macho_to_elf` puts in the
    # shape the rest of this file reads.
    "aarch64-linux-android",
    "x86_64-linux-android",
    "aarch64-apple-ios",
    "aarch64-apple-ios-sim",
)
SYMBOLS = (
    "ct_reduce_q", "ct_power2round", "ct_decompose_32", "ct_decompose_88",
    "ct_compress_1", "ct_compress_4", "ct_compress_5", "ct_compress_10",
    "ct_compress_11", "ct_cbd2", "ct_cbd3", "ct_reduce_12", "ct_unpack8_12",
    "ct_pack8_12", "ct_barrett_reduce", "ct_montgomery_reduce", "ct_select_u32", "ct_select_u64", "ct_hex_encode",
    "ct_base64_encode",
    "ct_base64url_encode", "ct_base64url_decode",
    "ct_base64url_encode_nopad", "ct_base64url_decode_nopad",
    "ct_select_u8", "ct_eq_4", "ct_zero_4", "ct_lt_be_4", "ct_cmov_4", "ct_cswap_4",
    # FrodoKEM-1344: the sampler, the decoding of M, and decapsulation's
    # comparison and selection; the other sets' tables and (D, B), and
    # FrodoKEM-640's 15-bit comparison.
    "ct_frodo_sample", "ct_frodo_decode", "ct_frodo_verify_select",
    "ct_frodo_sample_976", "ct_frodo_sample_640", "ct_frodo_decode_976",
    "ct_frodo_decode_640", "ct_frodo_verify_select_640",
)
# P-256 field and scalar operations: what hashing to the curve, the OPRF,
# ECDH and ECDSA are built from.
P256 = tuple(
    f"ct_p256_{field}_{op}"
    for field in ("fp", "fn")
    for op in ("reduce", "add", "sub", "mul", "neg", "cmov", "eq", "is_odd")
)
SYMBOLS += P256
# Ed25519 scalar arithmetic modulo L, on the secret nonce and S.
ED25519 = ("ct_ed25519_reduce_wide", "ct_ed25519_mul_add")
SYMBOLS += ED25519
# Ed448 signing, portable: the field, the table read and the recoding of the
# secret nonce, the group operations, the windowed multiplication, and the
# scalar arithmetic modulo L. Required on the 64-bit targets only. Its field
# is eight 56-bit limbs with 128-bit products; on the 32-bit targets each
# product is a multi-word loop, and the arithmetic clears and copies through
# runtime-library calls, which these rules do not read (docs/CONSTANT_TIME.md,
# "Ed448").
ED448 = tuple(
    f"ct_ed448_{op}"
    for op in (
        "fe_mul", "fe_square", "fe_invert", "fe_to_bytes", "select",
        "signed_digits", "add_affine", "double", "mul_scalar", "reduce",
        "mul_add",
    )
) + ("ct_x448_ladder", "ct_safegcd_invert_448")
SYMBOLS += ED448
# P-521's 58-bit unsaturated field and ECDH's constant-time multiplication on
# it: 128-bit column products, so, like Ed448's, required on the 64-bit
# targets only.
P521_58 = tuple(
    f"ct_p521_58_{op}"
    for op in ("mul", "square", "double", "add_affine", "mul_scalar")
) + ("ct_p521_digits6",)
SYMBOLS += P521_58
# The generic curves' incomplete additions on P-256, each selecting its
# result by two identity masks behind register barriers (`Point::add_unequal`,
# the generic multiplication's; `Point::add_affine_unequal_or_keep`, the
# generator table's and a prepared key's), and the divsteps inversions of
# P-256's and P-384's two rings: in assembly on x86-64, `safegcd`'s Rust
# steps (`hdstep`, `divstep`) elsewhere. The divsteps are 64-bit only; the
# additions' field on the 32-bit targets is the generic Montgomery word loop
# the P-256 probes above already read, so, like Ed448's, these are required
# on the 64-bit targets only.
NIST_64 = (
    "ct_p256_add_unequal", "ct_p256_add_affine_or_keep",
    "ct_p256_fp_invert", "ct_p256_fn_invert", "ct_p384_fp_invert",
    "ct_p384_fn_invert",
    # The secret digit's read of a window, into the caller's entry: a
    # prepared P-384 key's (ECDH), the P-256 generator table's (signing), and
    # the Jacobian windows of P-256 and P-384. Each loop over the entries is
    # excused, up to the ceilings below; each must also leave its frame clean
    # (STACK_CLEAN).
    "ct_p384_comb_select", "ct_p256_table_select",
    "ct_p256_window_select", "ct_p384_window_select",
    # The generic windowed multiplication whole (`Point::mul_scalar_generic`),
    # on P-256 and P-384: what their ECDH runs on aarch64, and on x86-64
    # without BMI2 and ADX. Its loops and copies are excused up to the
    # ceilings below.
    "ct_p256_mul_scalar_generic", "ct_p384_mul_scalar_generic",
)
SYMBOLS += NIST_64
# The portable radix-2^51 field's addition (`Fe::add`, ic-ec's field.rs), the
# field X25519 and Ed25519 run on without MULX/ADX, limbs in and limbs out:
# the reference IronProof proves `ct_fe64_add` against. Required on the
# 64-bit targets only: 32-bit RISC-V takes the ten-limb field instead, and
# the harness compiles it where pointers are 64 bits.
FE51 = ("ct_fe51_add",)
SYMBOLS += FE51
# P-256's portable field (`p256_field`'s module functions in ic-ec, not its
# `active` dispatch, which is the assembly on x86-64): addition,
# subtraction, and the schoolbook multiplication and squaring with the
# reduction specialised to the prime, on words below p. What P-256 runs on
# aarch64, and what IronProof reads in LLVM IR. Required on the 64-bit
# targets only: the harness compiles them where pointers are 64 bits, and
# the 32-bit targets run the generic word loop the P-256 probes above read.
P256_FIELD = tuple(f"ct_p256_field_{op}" for op in ("add", "sub", "mul", "square"))
SYMBOLS += P256_FIELD
# P-384's portable field (`Fp`'s generic Montgomery operations in ic-ec, not
# its `mul` and `square`, which on x86-64 dispatch to the MULX/ADX assembly):
# addition, subtraction, and the word-loop Montgomery multiplication and
# squaring, on words below p. What P-384 runs on aarch64, and what IronProof
# reads in LLVM IR. Required where P-256's are, on the 64-bit targets only.
P384_FIELD = tuple(f"ct_p384_field_{op}" for op in ("add", "sub", "mul", "square"))
SYMBOLS += P384_FIELD
# Specialized portable post-quantum bit packing and unpacking on 64-bit
# targets (x86-64 and aarch64): ML-KEM's scalar u64/u32 `ByteEncode_12`
# (secret key `s`) and ML-DSA's specialized `bit_pack` / `bit_unpack` for
# secret `s1`/`s2` (`eta = 2`, `eta = 4`), `t0` (`d = 13`), and `ExpandMask`
# (`gamma1 = 2^17`, `2^19`). Their fixed-count loops stay rolled on 32-bit
# targets (where only P-256 loops are excused), so these gate on the six
# 64-bit targets.
PQ_ENCODE_64 = (
    "ct_mlkem_byte_encode_12",
    "ct_mldsa_bit_pack_eta2", "ct_mldsa_bit_unpack_eta2",
    "ct_mldsa_bit_pack_eta4", "ct_mldsa_bit_unpack_eta4",
    "ct_mldsa_bit_pack_t0", "ct_mldsa_bit_unpack_t0",
    "ct_mldsa_bit_unpack_y18", "ct_mldsa_bit_unpack_y20",
)
SYMBOLS += PQ_ENCODE_64
# The x86-64 Curve25519 backends: the MULX/ADX field, X25519's ladder step and
# signing's group operations on it, and the AVX-512 IFMA four-lane forms.
# They compile for x86-64 only, so they are required there and nowhere else.
X86_ONLY = (
    "ct_fe64_mul", "ct_fe64_square", "ct_fe64_add", "ct_fe64_sub",
    "ct_fe64_mul121666", "ct_fe64_invert", "ct_x25519_fe64_step",
    "ct_x25519_fe64_double", "ct_ed25519_fe64_select",
    "ct_ed25519_fe64_madd_ext2", "ct_ed25519_fe64_dbl_nadd",
    "ct_ed25519_fe64_nsub_madd_msub",
    # Signing's radix-32 path on AVX2: the sixteen-entry table read, the step
    # with the next read inside its additions, and the digits themselves.
    "ct_ed25519_fe64_scan", "ct_ed25519_fe64_madd_ext2_scan", "ct_ed25519_digits32",
    "ct_x25519_ifma_step", "ct_x25519_ifma_ladder",
    "ct_ed25519_ifma_select", "ct_ed25519_ifma_add",
    "ct_ed25519_ifma_double", "ct_ed25519_ifma_negate",
    "ct_f51x4_mul_base_dual",
    # P-256's field multiplication and squaring on MULX/ADCX/ADOX, chosen at
    # run time where the CPU has BMI2 and ADX, and the point formulas that are
    # whole blocks of that assembly; the P-256 probes above, built without
    # `std`, compile to the baseline sequence, so these name the others.
    # P-384's field multiplication and squaring specialised to its prime, its
    # scalar ring's multiplication and its point formulas exist only here.
    # (The divsteps inversions of P-256's and P-384's two rings, 64-bit
    # only, are NIST_64 below.)
    "ct_p256_fp_mul_adx", "ct_p256_fp_square_adx",
    # The field's addition and subtraction on words: the assembly that
    # p256_field dispatches to, without the conversions around it.
    "ct_p256_fp_add_words", "ct_p256_fp_sub_words",
    # Its multiplication and squaring without ADX, on words, likewise.
    "ct_p256_fp_mul_plain_words", "ct_p256_fp_square_plain_words",
    "ct_p256_point_double_adx", "ct_p256_point_add_adx",
    "ct_p256_point_add_affine_adx",
    "ct_p384_fp_mul_adx", "ct_p384_fp_sqr_adx", "ct_p384_fn_mul_adx",
    "ct_p384_point_double_adx", "ct_p384_point_add_adx",
    "ct_p384_point_add_affine_adx",
    # P-521's field multiplication and squaring, reduced by its Mersenne
    # prime, on words, and both rings' inversions by divsteps. All four are
    # 64-bit only, and held here on x86-64; on aarch64 P-521's portable
    # divsteps are read inside ct_p521_58_mul_scalar.
    "ct_p521_fp_mul_words", "ct_p521_fp_square_words", "ct_p521_fp_invert",
    "ct_p521_fn_invert",
    # The doublings in place that the multiplications without IFMA run five
    # to a digit, and one digit's addition in each: the entry's read, the
    # formula, and the masks that select its identity cases. P-384's reads
    # an affine window, P-256's a Jacobian one; P-256's generator table, as
    # signing reads it, has its own.
    "ct_p256_point_double_in_place_adx", "ct_p384_point_double_in_place_adx",
    "ct_p384_ladder_add", "ct_p256_ladder_add", "ct_p256_table_add",
    # The start of P-384's multiplication on MULX/ADX: the top digit's read
    # from the affine window, and the accumulator set from it or to the
    # identity by its zero-digit mask (`top_zero`).
    "ct_p384_mul_scalar_start",
    # RSA's windowed-exponentiation table read at 2048 bits. Its masked scan is
    # unrolled on x86-64. On the 32-bit targets and RISC-V LLVM keeps the entry
    # loop rolled, a loop over a public count, so the probe is x86-64 only.
    "ct_rsa_select_2048",
    # The same read from the 32 entries of the five-bit window that RSA's
    # primes are exponentiated with: the SSE2 scan, which a build without
    # `std` takes, and the AVX2 read, entry by entry into four, six or eight
    # accumulators, at each prime width (1024, 1536, 2048 bits).
    "ct_rsa_select32_2048", "ct_rsa_select32_avx2_1024", "ct_rsa_select32_avx2_1536",
    "ct_rsa_select32_avx2_2048",
    # The read at 8192 bits, the 128-word capacity's sixteen entries, which
    # has no vector scan: the portable loop over every word of every entry.
    "ct_rsa_select_8192",
    # ChaCha20's sixteen-block AVX-512 keystream, one straight-line group and
    # the Rust loop over two of them, Poly1305's four-lane AVX2 step
    # and final lane folding, under the key's r and s, and its
    # eight-lane AVX-512 IFMA run over four groups.
    "ct_chacha20_zmm_group", "ct_chacha20_zmm_groups2", "ct_poly1305_avx2_step",
    "ct_poly1305_avx2_finish", "ct_poly1305_ifma",
    # Keccak-f[1600] over eight states, one block of assembly on thirty-one
    # zmm registers; its loop over the twelve round pairs is a counter loop.
    "ct_keccak_x8_permute",
    # Keccak-f[1600] over four states on AVX2, one state per 64-bit lane: the
    # four-lane permutation ML-KEM's and SHAKE's batched squeezes take where
    # AVX-512 is absent.
    "ct_keccak_x4_permute",
    # The same on AVX-512VL, the form the dispatcher takes where the CPU has
    # it: rotations in one instruction, chi in one ternary logic each.
    "ct_keccak_x4_permute_avx512vl",
    # BLAKE3 over eight whole chunks on AVX2, one block of assembly on the
    # sixteen ymm registers under the key; its loop over the sixteen blocks of
    # a chunk is a counter loop. The same over eight parent nodes, one block
    # each, with no loop.
    "ct_blake3_hash8", "ct_blake3_parents8",
    # Short messages: ChaCha20's two-block AVX2 kernel, two blocks side by
    # side in each register and its rounds written out, once and as two
    # pairs; ChaCha20's eight-block AVX2 kernel over a 512-byte group, alone
    # and with the radix-2^64 Poly1305 stitched into its rounds over another;
    # the AEAD's tag in radix 2^64 over thirteen bytes of associated data and
    # sixty-four of ciphertext; and HMAC-SHA256's SHA-NI key-pad compressions
    # and its last inner and outer compressions.
    "ct_chacha20_avx2_pair", "ct_chacha20_avx2_two_pairs",
    "ct_chacha20_avx2_short_pair", "ct_chacha20_avx2_short_pair_xor",
    "ct_chacha20_short_pair_vl", "ct_chacha20_short_pair_vl_xor",
    "ct_chacha20_short_quad",
    "ct_chacha20_avx2_eight_blocks", "ct_chacha20_avx2_eight_blocks_mac",
    "ct_poly1305_short",
    "ct_hmac_sha256_pads", "ct_hmac_sha256_tail",
    # RSA's Montgomery products at 2048 bits: the MULX/ADCX/ADOX product, the
    # AVX-512 IFMA almost-Montgomery product, and the portable CIOS product.
    # Each loops over the public width, and their loop branches are excused by
    # the x86-64 rules below, up to X86_EXCUSE_CEILINGS. On the 32-bit targets
    # the CIOS product clears its accumulator with a runtime-library call and
    # its loop tests do not fit the 32-bit counter shapes, so it is not
    # required there.
    "ct_rsa_adx_mont_mul_2048", "ct_rsa_ifma_amm_2048", "ct_rsa_cios_2048",
    # The portable CIOS product at 8192 bits, 128 words: an RSA-8192
    # modulus without MULX/ADX.
    "ct_rsa_cios_8192",
    # The MULX/ADCX/ADOX square at 2048 bits, and the straight-line product
    # and square at 1024 bits that RSA-2048 signing runs on. At 2048 bits,
    # RSA-4096's primes, both are one level of Karatsuba over the 1024-bit
    # kernels; the eight-word blocks they replaced there are read at 1536
    # bits, RSA-3072's primes.
    "ct_rsa_adx_mont_sqr_2048", "ct_rsa_adx_mont_mul_1024", "ct_rsa_adx_mont_sqr_1024",
    "ct_rsa_adx_mont_mul_1536", "ct_rsa_adx_mont_sqr_1536",
    # Four of the 2048-bit pieces on their own, so IronProof can state each on
    # its arguments: the absolute difference, the Karatsuba middle terms, and
    # the final conditional subtraction.
    "ct_rsa_abs_diff_16", "ct_rsa_kara_mid", "ct_rsa_kara_mid_sub", "ct_rsa_finish_2048",
    # The two schoolbook kernels at 16 words, the products that Karatsuba's
    # three sub-products are: straight-line MULX/ADCX/ADOX, with no loop.
    "ct_rsa_mul_16", "ct_rsa_sqr_16",
    # The 2048-bit Montgomery reduction on its own, one block of eight
    # quotient words and the four blocks together, looping over the groups as
    # the reduction in the whole product does.
    "ct_rsa_redc_block_2048", "ct_rsa_redc_2048",
    # RSA's whole exponentiation on AVX-512 IFMA, compiled once per width:
    # at 1024 bits, each of RSA-2048's two CRT exponentiations, at 1536 bits,
    # each of RSA-3072's, through its own kernel, and at 2048 bits, RSA-2048's
    # modulus. Its loops are excused the same way.
    "ct_rsa_ifma_pow_1024", "ct_rsa_ifma_pow_1536", "ct_rsa_ifma_pow_2048",
    # Both of RSA-2048's CRT exponentiations at once, on the dual kernel,
    # which advances the two in one loop, and the same for RSA-3072's and
    # RSA-4096's, at 1536 and 2048 bits. Their loops are excused the same way.
    "ct_rsa_ifma_pow2_1024", "ct_rsa_ifma_pow2_1536", "ct_rsa_ifma_pow2_2048",
    # AES-GCM's eight-block (AES-NI, PCLMULQDQ), sixteen-block (VAES-256) and
    # 512-bit (AVX-512) loops at AES-256 over a fixed count of groups, sealing
    # and opening, one group alone, and the twist of a power of H. The 512-bit
    # loops are the sixteen-block kernel on zmm registers, and the same over
    # thirty-two blocks. The loops' back edges are excused by the x86-64
    # counter-loop rule below.
    "ct_gcm_clmul8_seal", "ct_gcm_clmul8_open", "ct_gcm_clmul8_group",
    # P-256's generator table scan and SHA-512's compression, on AVX2.
    "ct_p256_scan_avx2", "ct_sha512_avx2_compress",
    # The same SHA-512 source compiled with BMI1 and BMI2 (`rorx`, `andn`),
    # which is what runs where the CPU has them.
    "ct_sha512_avx2_bmi2_compress",
    # SHA-512 two blocks at a time, both schedules in `ymm` registers and
    # `W + K` stored and wiped, which runs over two blocks or more.
    "ct_sha512_avx2_bmi2_compress2",
    # One-shot SHA-512 and HMAC-SHA-512 (one-shot and incremental finish) on
    # AVX2+BMI2: register-ring single-block compression and paired-block
    # `two_blocks_ymm!` over secret-keyed pads and fixed-length messages.
    "ct_sha512_digest_bmi2",
    "ct_hmac_sha512_one_shot_bmi2",
    "ct_hmac_sha512_finish_bmi2",
    # ML-KEM's AVX2 routines that see secrets.
    "ct_mlkem_avx2_ntt",
    "ct_mlkem_avx2_inv_ntt",
    "ct_mlkem_avx2_basemul_add",
    "ct_mlkem_avx2_compress_1",
    "ct_mlkem_avx2_compress_11",
    "ct_mlkem_avx2_decode12",
    "ct_mlkem_avx2_cbd2",
    "ct_mlkem_avx2_normalize",
    "ct_mlkem_avx2_to_mont",
    "ct_mlkem_avx2_add_assign",
    "ct_mlkem_avx2_sub_assign",
    "ct_mlkem_avx2_reduce",
    "ct_mlkem_avx2_decode_decompress_1",
    "ct_mlkem_avx2_decode_decompress_4",
    "ct_mlkem_avx2_decode_decompress_5",
    "ct_mlkem_avx2_decode_decompress_10",
    "ct_mlkem_avx2_decode_decompress_11",
    "ct_mlkem_avx2_byte_encode_4",
    "ct_mlkem_avx2_byte_encode_5",
    "ct_mlkem_avx2_byte_encode_10",
    "ct_mlkem_avx2_byte_encode_11",
    "ct_mlkem_avx2_byte_encode_12",
    # ML-DSA's AVX2 routines, all of which see secrets in signing.
    "ct_mldsa_avx2_ntt",
    "ct_mldsa_avx2_inv_ntt",
    "ct_mldsa_avx2_pointwise",
    "ct_mldsa_avx2_pointwise_acc",
    # ML-DSA's rounding and bound checks on AVX2, on `w`, `z`, `w - c s2`
    # and `c t0` in signing.
    "ct_mldsa_avx2_reduce",
    "ct_mldsa_avx2_w1_32", "ct_mldsa_avx2_w1_88",
    "ct_mldsa_avx2_z",
    "ct_mldsa_avx2_r0_32", "ct_mldsa_avx2_r0_88",
    "ct_mldsa_avx2_hint_32", "ct_mldsa_avx2_hint_88",
    # Argon2's compression function on AVX2, writing and XORing.
    "ct_argon2_avx2_compress", "ct_argon2_avx2_compress_xor",
    # AES-NI's key expansion at each key length (aes/x86_keyexp.rs), both
    # schedules: straight-line, and what a key set up per message runs.
    "ct_aes128_aesni_expand", "ct_aes192_aesni_expand", "ct_aes256_aesni_expand",
    # AES-NI at AES-256 outside the bulk loops, and AES-GCM's short path.
    "ct_aes256_aesni_encrypt", "ct_aes256_aesni_decrypt", "ct_aes256_aesni_encrypt8",
    "ct_aes256_aesni_ctr8", "ct_gcm_short_seal", "ct_gcm_short_open",
    "ct_gcm_vaes256_seal", "ct_gcm_vaes256_open", "ct_gcm_vaes256_group",
    "ct_gcm_vaes512_seal", "ct_gcm_vaes512_open",
    "ct_gcm_vaes512x32_seal", "ct_gcm_vaes512x32_open",
    "ct_gcm_twist",
    # AES-NI's other modes at AES-256: eight blocks decrypted, CBC's
    # parallel decryption and its serial encryption and MAC chain, the
    # whole-block counter, XTS and OCB each way over one batch of eight; and
    # POLYVAL's carry-less absorb and multiply in its own byte order.
    "ct_aes256_aesni_decrypt8", "ct_aes256_aesni_cbc_decrypt8",
    "ct_aes256_aesni_cbc_encrypt4", "ct_aes256_aesni_cbc_mac4",
    "ct_aes256_aesni_ctr128_8",
    "ct_aes256_aesni_xts8_encrypt", "ct_aes256_aesni_xts8_decrypt",
    "ct_aes256_aesni_ocb8_encrypt", "ct_aes256_aesni_ocb8_decrypt",
    "ct_polyval_clmul_absorb8", "ct_polyval_clmul_mul",
    # The 512-bit VAES mode kernels at AES-256, two groups each: CTR (both
    # counters), XTS each way, CBC decryption; and POLYVAL on VPCLMULQDQ.
    "ct_aes256_vaes512_ctr", "ct_aes256_vaes512_ctr_le32",
    "ct_aes256_vaes512_xts_encrypt", "ct_aes256_vaes512_xts_decrypt",
    "ct_aes256_vaes512_cbc_decrypt", "ct_polyval_vpclmul512",
    # The same over one group, the count the constant 1, for IronProof.
    "ct_aes256_vaes512_ctr_g1", "ct_aes256_vaes512_ctr_le32_g1",
    "ct_aes256_vaes512_xts_encrypt_g1", "ct_aes256_vaes512_xts_decrypt_g1",
    "ct_aes256_vaes512_cbc_decrypt_g1", "ct_polyval_vpclmul512_g1",
    # P-256's and P-384's point formulas on AVX-512 IFMA (nist::ifma_kernels,
    # generated), each kernel one block of straight-line assembly; the secret
    # digit's read of a window of lane vectors, every entry under a mask; and
    # the conversion of a secret-derived result back to the Fp form.
    "ct_p256_ifma_double", "ct_p256_ifma_add", "ct_p256_ifma_madd", "ct_p256_ifma_madd4",
    "ct_p256_ifma_from_fp", "ct_p256_ifma_to_fp", "ct_p256_ifma_to_fp4",
    "ct_p256_ifma_select", "ct_p256_ifma_scan", "ct_p256_ifma_from_limbs",
    "ct_p256_proj_double_n", "ct_p256_proj_add_ct", "ct_p256_proj_scan16",
    "ct_p384_ifma_double", "ct_p384_ifma_add", "ct_p384_ifma_madd", "ct_p384_ifma_madd4",
    "ct_p384_ifma_from_fp", "ct_p384_ifma_to_fp", "ct_p384_ifma_to_fp4",
    "ct_p384_ifma_select", "ct_p384_ifma_scan", "ct_p384_ifma_from_limbs",
    # X448's ladder on MULX/ADCX/ADOX (scripts/gen_adx_521_448.py): the step,
    # one straight-line block over the workspace, the ladder of 448 of them
    # around it, and the field's product and square that the step is made of.
    "ct_x448_adx_step", "ct_x448_adx_ladder", "ct_p448_adx_mul", "ct_p448_adx_sqr",
    # Ed448 verification's doubling and addition on the same field, each one
    # straight-line block over the workspace.
    "ct_ed448_adx_double", "ct_ed448_adx_add",
    # P-521's doubling and mixed addition on MULX/ADX, each one straight-line
    # block over a workspace; the field's product and square, which push rbx
    # and rbp; the AVX2 affine generator-table scan; and the ECDH and
    # fixed-base generator-table multiplications that run the blocks.
    "ct_p521_adx_double", "ct_p521_adx_add_affine", "ct_p521_adx_mul",
    "ct_p521_adx_sqr", "ct_p521_adx_mul_scalar", "ct_p521_adx_scan_affine",
    "ct_p521_adx_table_mul",
    # P-521's four-lane AVX-512 IFMA field multiplication, constant-time
    # 16-entry AVX2 window selection, and full variable-base scalar
    # multiplication.
    "ct_p521_ifma_mul4", "ct_p521_ifma_select", "ct_p521_ifma_mul_scalar",
    # The vector-register clear (`ic_core::vregs::Wipe`) that ML-KEM holds
    # across each whole operation, constructed and dropped and nothing else.
    # Its paths are chosen from the cached CPUID answers; it is read by the
    # "cpu-feature dispatch" rule below and by X86_WIPED_ALL.
    "ct_vregs_wipe",
)
SYMBOLS += X86_ONLY
# The ARMv8 backends behind ic-cipher's and ic-hash's `aarch64-crypto`
# feature: AES at AES-256 (each probe loads the key first, so the decryption
# probe reads the AESIMC derivation of the inverse cipher's keys), one block
# each way and a batch of four; the PMULL GHASH multiply and its eight-block
# absorb over three groups; SHA-256 compression over four blocks and SHA-512
# over two. They compile for aarch64 only, so they are required there and
# nowhere else. aarch64 also runs every probe that is not x86-64-only.
AARCH64_ONLY = (
    "ct_aes256_armv8_encrypt", "ct_aes256_armv8_decrypt", "ct_aes256_armv8_encrypt4",
    "ct_ghash_pmull_mul", "ct_ghash_pmull_absorb8",
    "ct_sha256_armv8_compress", "ct_sha512_armv8_compress",
)
SYMBOLS += AARCH64_ONLY
# Probes compiled only where BMI2 and ADX are on for the whole build
# (FEATURE_BUILDS), and read only there; not in SYMBOLS, so the default builds
# neither have nor require them. The whole of P-384's multiplication on
# MULX/ADX (`p384_x86::mul_scalar_unchecked`), scalar to result: the
# recoding, the public point's window and its inversion, every digit's read,
# doublings and addition, the complete addition at the end, and the wipes. In
# a build without `std` the CPU check folds to the generic arithmetic unless
# the features are on, so only this build compiles what an ADX CPU runs: the
# field's product and the point formulas as MULX/ADX blocks, everywhere in it.
# The same for P-256's (`p256_x86::mul_scalar_unchecked`), and for the two
# multiplications on AVX-512 IFMA (`ifma::mul_scalar` inside its MCDT
# guard): those choose IFMA at run time, by CPUID, on any build, but the
# `Fp` arithmetic inside them (the final complete addition, the conversion
# out of lanes) is chosen by `has_adx`, which every CPU with IFMA answers
# yes; no `cfg` they compile under names an AVX-512 feature.
X86_ADX_BUILD = ("ct_p384_mul_scalar", "ct_p256_mul_scalar",
                 "ct_p256_ifma_mul_scalar", "ct_p384_ifma_mul_scalar")


def symbols_for(target):
    """The probes `target` must have."""
    if target.startswith("x86_64"):
        return tuple(s for s in SYMBOLS if s not in AARCH64_ONLY)
    if target.startswith("aarch64"):
        return tuple(s for s in SYMBOLS if s not in X86_ONLY)
    return tuple(s for s in SYMBOLS
                 if s not in X86_ONLY and s not in AARCH64_ONLY and s not in ED448
                 and s not in P521_58 and s not in NIST_64 and s not in FE51
                 and s not in P256_FIELD and s not in P384_FIELD
                 and s not in PQ_ENCODE_64)

# Runtime-library routines a probe may call on a target, because their bodies
# are disassembled from that target's compiler_builtins and held to the same
# rules as the probes. Cortex-M0 has no 32x32->64 multiply, so every wide
# product in the P-256 arithmetic is a call to `__aeabi_lmul`.
VERIFIED_EXTERNAL = {
    "thumbv6m-none-eabi": ("__aeabi_lmul",),
}

# On the 32-bit targets LLVM keeps P-256's Montgomery word loop rolled, and on
# RISC-V zeroes its scratch array with `memset`. Those findings are excused by
# rule, each rule about the instructions around the finding rather than its
# text, and only in the P-256 probes on these targets; everything else still
# fails. Each rule also has a ceiling, the number it excused when the findings
# were last read (docs/CONSTANT_TIME.md): more than that fails too, so a new
# loop or a new call is read before it is accepted, rather than passing because
# it resembles an old one.
# Counted per probe, following calls: one loop in a shared `from_mont` is
# counted once for each probe that reaches it. Read on 2026-10-12, rustc 1.99.0.
EXCUSE_CEILINGS = {
    "thumbv6m-none-eabi": {"counter loop": 32, "unconditional jump": 40,
                           "literal-pool jump": 12},
    "thumbv7em-none-eabihf": {"counter loop": 32},
    "riscv32imac-unknown-none-elf": {"stack-bound loop": 16, "constant memset": 16},
}

# On x86-64 three rules (X86Body, below) excuse loops over a public count, and
# only in the probes named here, each rule up to the number of findings it
# excused when they were read one by one (docs/CONSTANT_TIME.md, "Loops on
# x86-64"). A probe not named excuses nothing; one finding more than its
# ceiling fails. Counted per probe, following calls. Read on 2026-10-13,
# rustc 1.99.0.
X86_EXCUSE_CEILINGS = {
    # Ed448 and X448 (docs/CONSTANT_TIME.md, "Ed448", and "The Karatsuba
    # field, 2026-12-03"). Every loop here runs a count fixed in the source.
    # The field's product and square are straight-line, so a probe that
    # only multiplies (the group operations) is not named and may not loop.
    # What loops: the three long squaring chains of an inversion (48, 96 and
    # 223, `square_n` called with constants, its loop around a call to
    # `square`), the eight entries of a table read, the 113 carries of the
    # recoding, the 15 x 15 words of `mul_add`, `mul_scalar`'s 114 windows
    # (its window out of line) and the 15 additions building its table, and
    # X448's 448 ladder steps (`addq $-1, %r12; jb` around a call to the
    # out-of-line step) with its inversion's three chains. `reduce` folds at
    # 2^446 in straight-line code and loops only over the bytes it loads
    # (114, or 120 in `mul_add`, which also loads k, s and r, 56 bytes each,
    # each loop closed by a `jmp` back). The jumps enter or leave those
    # loops. Re-read on 2026-12-03, rustc 1.100.0.
    "ct_ed448_fe_invert": {"counter loop": 3},
    "ct_ed448_select": {"counter loop": 1},
    "ct_ed448_signed_digits": {"counter loop": 1, "unconditional jump": 1},
    "ct_ed448_mul_scalar": {"counter loop": 2},
    "ct_ed448_reduce": {"counter loop": 1},
    "ct_ed448_mul_add": {"counter loop": 5, "unconditional jump": 3},
    "ct_x448_ladder": {"counter loop": 4},
    # The ladder on MULX/ADX: its 448 steps around the out-of-line step,
    # then the portable inversion's three squaring chains. The step itself,
    # and the product and square on their own, are straight-line and may not
    # loop.
    # X448's ladder on MULX/ADX: the 448 steps (`addq $-1, %rbx; jb` around
    # the call to the out-of-line step), the clearing of the workspace
    # afterwards (`addq $64, %rbp; cmpq $1024, %rbp; jne`), and the portable
    # inversion's three chains, as ct_x448_ladder. The memset zeroes the
    # workspace before the first step: 968 bytes at a constant offset from
    # rsp. Read on 2026-12-03, rustc 1.100.0.
    "ct_x448_adx_ladder": {"counter loop": 5, "constant memset": 1},
    # P-521's ECDH multiplication on MULX/ADX: ct_p521_58_mul_scalar's seven
    # loops (the scalar's 66 bytes, the 525 digit bits, the window's two, the
    # sixteen entries of the table read, the digits around the out-of-line
    # step, and `Fp`'s product in the complete addition at the end), and the
    # clearing of the workspace afterwards (`cmpq $1240, %rax; jne`). The
    # doubling and the mixed addition are straight-line blocks. The memset
    # zeroes the workspace before the first digit, at a constant offset from
    # rsp. Read on 2026-12-03, rustc 1.100.0.
    "ct_p521_adx_mul_scalar": {"counter loop": 8, "constant memset": 1},
    # P-521's AVX2 generator-table affine scan (`scan_avx2_18`): one loop over
    # the 32 18-word entries (`addq $144, %rax; cmpq $4608, %rax; jne`), the
    # secret digit deciding only the masks; also STACK_CLEAN. Read on
    # 2026-12-10, rustc 1.100.0.
    "ct_p521_adx_scan_affine": {"counter loop": 1},
    # P-521's fixed-base generator-table multiplication on MULX/ADX
    # (`p521_58::adx::table_mul_bytes_with`): six counter loops (the scalar's
    # 66 bytes and 86 six-bit windows in `digits6_p521`, the 86 incomplete
    # mixed-addition windows around `AffineWindow::select_into` and inlined
    # `add_affine_known_inf`, `select_into`'s 32-entry scan, `ws.zeroize()`
    # over 1240 bytes, and `Fp::mul`'s 9 rows in the final complete addition
    # for digit 86) and one constant memset (1216 bytes zeroing `ws`). Read on
    # 2026-12-10, rustc 1.100.0.
    "ct_p521_adx_table_mul": {"counter loop": 6, "constant memset": 1},
    # P-521's canonical 87-digit 6-bit signed recoding (`digits6_p521`): the
    # scalar's 66 bytes into words (`cmpq $66`) and the 86 six-bit windows
    # (`addq $6, %rax; cmpq $516, %rax; jne`); the top digit and wipe of
    # `Secret` are straight-line. Read on 2026-12-10, rustc 1.100.0.
    "ct_p521_digits6": {"counter loop": 2},
    # Curve25519's fused 251-step clamped X25519 IFMA Montgomery ladder
    # (`f51x4::x25519_ladder_loop_asm`, `ymm0..ymm15` only): one counted loop
    # (`movl $253, %ecx ... decq %rcx; cmpq $2, %rcx; jne`), in-loop public-
    # index scalar bit extraction, constant-time `vpblendvb` swap, in-block
    # spill wipe, and `vzeroall` verified by `X86_WIPED`. Read on 2026-12-10,
    # rustc 1.100.0.
    "ct_x25519_ifma_ladder": {"counter loop": 1},
    # Curve25519's 8-lane AVX-512 IFMA dual-accumulator radix-16 basepoint
    # kernel (`f51x4::mul_base_dual_asm`, `zmm0..zmm15` only): the inner
    # 8-entry table scan (`dec; jnz`) and the outer 32-window pass (`dec; jnz`).
    # Read on 2026-12-10, rustc 1.100.0.
    "ct_f51x4_mul_base_dual": {"counter loop": 2},
    # P-256 homogeneous projective IFMA fused multi-step doubling
    # (`p256_proj::p256_proj_double_n`, probed at `WIDTH = 5`, `ymm0..ymm15`
    # only): one counted loop (`dec; jnz`) over the public doubling count.
    # (`ct_p256_proj_add_ct` and `ct_p256_proj_scan16` are straight-line and
    # need no excuse.) Read on 2026-12-10, rustc 1.100.0.
    "ct_p256_proj_double_n": {"counter loop": 1},
    # P-521's four-lane AVX-512 IFMA window select (`select_window`): the
    # 16-entry AVX2 scan (`incq %rax; cmpq $16, %rax; jne`); conditional Y
    # negation and `ScanMasks` are straight-line. (`ct_p521_ifma_mul4` is
    # straight-line and needs no excuse.) Read on 2026-12-10, rustc 1.100.0.
    "ct_p521_ifma_select": {"counter loop": 1},
    # P-521's four-lane AVX-512 IFMA variable-base scalar multiplication
    # (`p521_58::ifma::mul_scalar_impl`): sixteen counter loops (in
    # `mul_scalar_impl`: the scalar's 66 bytes, the 105 five-bit windows,
    # `load_point`'s two 9-row `Fp::mul` products, and the 104 middle digits;
    # in `double4` two 9-limb carry-fold loops (`cmpq $288`) and one 11-limb
    # round loop (`cmpq $352`), and in `add4` two of each, all stepping
    # `addq $32`: the asm `vpermq`/`vpblendd` shuffles stopped LLVM unrolling
    # them; `select_window`'s
    # 16-entry scan; `store_point`'s two 9-row `Fp::mul` products; and `Fp::mul`
    # in the final complete addition), one constant memset (2112-byte `Scratch`),
    # and twelve stack copies (5280-byte memset of `w[1..16]`, nine 352-byte
    # `Lanes11` copies building `w`, and two 352-byte `*acc = *tmp` copies in
    # `double5`). All stack wipes are unrolled straight-line volatile zero
    # stores. Read on 2026-12-12, rustc 1.100.0.
    "ct_p521_ifma_mul_scalar": {"counter loop": 16, "constant memset": 1,
                                "stack copy": 12},
    # P-521's ECDH multiplication on the 58-bit field. Its own body: the
    # scalar's 66 bytes into words (`cmpq $66`), the recoding's 105 windows
    # (`cmpq $525` on the bit offset), and the digits (`decq %rbx; jne`
    # around the out-of-line step); the window's seven pairs of multiples
    # (`addq $72, %r13; cmpq $504`) and a nine-word loop in its conversion
    # for the inversion (`incq %rax; cmpq $9`), the prefix products and the
    # way back down unrolled; the sixteen entries of the table read; and
    # `Fp`'s product in the complete addition at the end, as
    # ct_p521_fp_mul_words. The field, the doubling and the mixed addition
    # are straight-line. Read on 2026-12-03, rustc 1.100.0.
    "ct_p521_58_mul_scalar": {"counter loop": 7},
    # P-521's field product on words: the nine rows of the 9 x 9 schoolbook
    # product, `incq %rdi; cmpq $9, %rdi; jne`, rdi zeroed before the loop
    # and written nowhere else; the columns and the Mersenne fold are
    # straight-line. Read on 2026-12-03, rustc 1.100.0.
    "ct_p521_fp_mul_words": {"counter loop": 1},
    # P-384's portable field product and square (P384_FIELD): the generic
    # Montgomery multiplication's loop over the six words of b, one row of
    # CIOS a pass, `incq; cmpq $6; jne` on rcx (the product) or rdx (the
    # square), zeroed before the loop and spilled and reloaded inside it
    # ("spilled counters"); the row itself and the final subtraction are
    # straight-line. Read on 2026-12-06, rustc 1.100.0.
    "ct_p384_field_mul": {"counter loop": 1},
    "ct_p384_field_square": {"counter loop": 1},
    # MULX/ADX at 2048 bits: the three 1024-bit products or squares of
    # Karatsuba, the absolute differences and the recombination are
    # straight-line; what loops is the reduction, each of its four blocks
    # over its groups of eight steps (`test`/`je` on the group count in rbp,
    # `dec`, a `jmp` back), and the final subtraction's two loops (`jrcxz`
    # on rcx, stepped by `lea`).
    "ct_rsa_adx_mont_mul_2048": {"counter loop": 6, "unconditional jump": 6},
    "ct_rsa_adx_mont_sqr_2048": {"counter loop": 6, "unconditional jump": 6},
    # The final subtraction on its own: the same two loops (`jrcxz` on rcx,
    # stepped by `lea`, and a `jmp` back), counted by the public width.
    "ct_rsa_finish_2048": {"counter loop": 2, "unconditional jump": 2},
    # The reduction on its own: one block's loop over its groups, and the
    # four blocks' loops in the whole reduction.
    "ct_rsa_redc_block_2048": {"counter loop": 1, "unconditional jump": 1},
    "ct_rsa_redc_2048": {"counter loop": 4, "unconditional jump": 4},
    # MULX/ADX at 1536 bits, on the eight-word blocks: three product blocks
    # and three reduction blocks, each looping over its groups as above, and
    # the final subtraction's two loops.
    "ct_rsa_adx_mont_mul_1536": {"counter loop": 8, "unconditional jump": 8},
    # The same for the square: three blocks of cross products, the
    # diagonal's `jrcxz` loop, three reduction blocks, and the final
    # subtraction.
    "ct_rsa_adx_mont_sqr_1536": {"counter loop": 9, "unconditional jump": 9},
    # MULX/ADX at 1024 bits: the kernels are straight-line, and the two loops
    # are the final subtraction's.
    "ct_rsa_adx_mont_mul_1024": {"counter loop": 2, "unconditional jump": 2},
    "ct_rsa_adx_mont_sqr_1024": {"counter loop": 2, "unconditional jump": 2},
    # The table read's SSE2 scan: one `jrcxz` loop over pairs of words, at
    # sixteen entries and at 32.
    "ct_rsa_select_2048": {"counter loop": 1, "unconditional jump": 1},
    "ct_rsa_select32_2048": {"counter loop": 1, "unconditional jump": 1},
    # The AVX2 read: one `jrcxz` loop over the 32 entries, rcx counting up
    # from -32 by `lea`, rdi stepping one entry and rsi one mask.
    "ct_rsa_select32_avx2_1024": {"counter loop": 1, "unconditional jump": 1},
    "ct_rsa_select32_avx2_1536": {"counter loop": 1, "unconditional jump": 1},
    "ct_rsa_select32_avx2_2048": {"counter loop": 1, "unconditional jump": 1},
    # The kernel's row loop: `dec`/`jne` on the 40 rows.
    "ct_rsa_ifma_amm_2048": {"counter loop": 1},
    # The two inner j loops and the outer i loop of CIOS, the masked
    # subtraction's word loop, the jump into the outer loop and the inner
    # loop's back edge, and the zeroing of the 34-word accumulator.
    "ct_rsa_cios_2048": {"counter loop": 4, "unconditional jump": 2,
                         "constant memset": 1},
    # The same at 128 words, with one loop more: the masked subtraction's
    # select, four words a pass, which at 32 words is written out.
    "ct_rsa_cios_8192": {"counter loop": 5, "unconditional jump": 2,
                         "constant memset": 1},
    # The 128-word read: one loop over the words, two a pass, each pass
    # reading and masking that word of all sixteen entries.
    "ct_rsa_select_8192": {"counter loop": 1},
    # The whole IFMA exponentiation, following its calls. At 1024 bits: the
    # kernel's row loop (`dec`/`jne` on the 20 rows) three times, inlined
    # for the squaring and the multiplication in the window loop and once in
    # the out-of-line product everything else calls; the four squarings; the
    # table read's word loop (20 words); the window loop (`test`/`jne` on a
    # counter from `exp_bits`); the masking of the exponent (64 words, two a
    # time); the conversion out of radix 2^52 (16 words); the wipe of the
    # work area; and the `memset` that zeroes it on the stack.
    # Argon2's compression on AVX2, each mode its own instance: the eight rows
    # and the eight columns.
    # P-256's generator table scan: `addq $16`/`cmpq $256`/`jne` over the
    # thirty-two entries, rax indexing the masks. The digit decides only the masks.
    "ct_p256_scan_avx2": {"counter loop": 1},
    # SHA-512 on AVX2: `addq $5, %r15`/`cmpq $80`/`jne`, the five rounds to a
    # schedule group, over the eighty. The data decide no branch.
    "ct_sha512_avx2_compress": {"counter loop": 1},
    "ct_sha512_avx2_bmi2_compress": {"counter loop": 1},
    # SHA-512 two blocks at a time: the first block's rounds with both
    # schedules, eight passes of ten (`cmpq $688`/`jne`, the offset into the
    # W + K area and K, spilled and reloaded), and the second block's, five
    # passes of sixteen (`cmpq $1528`/`jne`, the offset kept in its slot and
    # reloaded for each address: "spilled counters" from the slot). The wipe
    # is written out.
    "ct_sha512_avx2_bmi2_compress2": {"counter loop": 2},
    # One-shot SHA-512 over 64 bytes on AVX2+BMI2 (`digest_short_bmi2`): one
    # counter loop (`movq $-16, %rsi`, spilled to `-104(%rsp)`, stepped by
    # `addq $16` to `cmpq $48; jb`) for rounds 0..64 in `compress_regs_body!`;
    # rounds 64..80 and the in-register tail padding are straight-line. Read on
    # 2026-12-10, rustc 1.100.0.
    "ct_sha512_digest_bmi2": {"counter loop": 1},
    # One-shot HMAC-SHA-512 over 64 bytes on AVX2+BMI2 (`hmac_one_shot_bmi2` +
    # out-of-line `hmac_outer_bmi2`): three counter loops (inner `two_blocks_ymm!`
    # first block `cmpq $688` and second block `cmpq $1528`, plus outer first
    # block `cmpq $688`) and one renamed counter loop (outer second block
    # `cmpq $1528`: counter initialized `movl $248, %r15d`, carried across
    # whole 64-bit register copies and `-24(%rsp)`, stepped `addq $256, %rcx`,
    # and returned to `%r15`). `wipe(wk)` is unrolled straight-line volatile
    # stores. Read on 2026-12-10, rustc 1.100.0.
    "ct_hmac_sha512_one_shot_bmi2": {"counter loop": 3, "renamed counter loop": 1},
    # Incremental HMAC-SHA-512 finalization over a 64-byte tail on AVX2+BMI2
    # (`hmac_finish_bmi2`): two counter loops (`cmpq $48; jb`, inner tail and
    # outer block `compress_regs_body!`); in-register tail padding and
    # `hmac_outer_block_ymm!` are straight-line. Read on 2026-12-10,
    # rustc 1.100.0.
    "ct_hmac_sha512_finish_bmi2": {"counter loop": 2},
    # ML-KEM's AVX2 routines: the eleven generated `asm!` kernels
    # (`scripts/gen_mlkem_avx2.py`), `sub_assign`, `decode_decompress_{1,4,5,10}`,
    # and `byte_encode_4` are straight-line and need no excuse. The remaining
    # five intrinsics kernels (`decode_decompress_11` and `byte_encode_{5,10,11,12}`)
    # each keep one fixed-count 16-iteration loop (`addq $22/$10/$32, %rax;
    # cmpq $352/$160/$512, %rax; jne`). Read on 2026-12-10, rustc 1.100.0.
    "ct_mlkem_avx2_decode_decompress_11": {"counter loop": 1},
    "ct_mlkem_avx2_byte_encode_5": {"counter loop": 1},
    "ct_mlkem_avx2_byte_encode_10": {"counter loop": 1},
    "ct_mlkem_avx2_byte_encode_11": {"counter loop": 1},
    "ct_mlkem_avx2_byte_encode_12": {"counter loop": 1},
    # Portable 64-bit post-quantum bit packing and unpacking (`PQ_ENCODE_64`):
    # each runs one fixed-count loop over the 256 coefficients (32 groups of 8
    # for `ByteEncode_12`, `eta = 2`, `eta = 4`, and `t0`; 64 groups of 4 for
    # `y18` and `y20`, or 8 vectorized iterations for `eta = 4`). Read on
    # 2026-12-10, rustc 1.100.0.
    "ct_mlkem_byte_encode_12": {"counter loop": 1},
    "ct_mldsa_bit_pack_eta2": {"counter loop": 1},
    "ct_mldsa_bit_unpack_eta2": {"counter loop": 1},
    "ct_mldsa_bit_pack_eta4": {"counter loop": 1},
    "ct_mldsa_bit_unpack_eta4": {"counter loop": 1},
    "ct_mldsa_bit_pack_t0": {"counter loop": 1},
    "ct_mldsa_bit_unpack_t0": {"counter loop": 1},
    "ct_mldsa_bit_unpack_y18": {"counter loop": 1},
    "ct_mldsa_bit_unpack_y20": {"counter loop": 1},
    # ML-DSA's AVX2 routines need none. They were intrinsics with two, three,
    # one and one counter loops (NTT, inverse, product, accumulated product);
    # they are now generated straight-line `asm!` blocks
    # (scripts/gen_mldsa_avx2.py), four calls a transform phase or a product,
    # which LLVM writes out: the probes are calls and nothing else. Read on
    # 2026-12-03.
    "ct_argon2_avx2_compress": {"counter loop": 2},
    "ct_argon2_avx2_compress_xor": {"counter loop": 2},
    "ct_rsa_ifma_pow_1024": {"counter loop": 9, "constant memset": 1},
    # At 1536 bits, through amm4, the same nine (30 rows, 30 words, 24 words),
    # and two the 1024-bit copy unrolls: the modulus's and the out-of-line
    # conversion into radix 2^52 (29 limbs each). The masked subtraction at the
    # end stays unrolled here, which is the one this has fewer than 2048 bits.
    "ct_rsa_ifma_pow_1536": {"counter loop": 11, "constant memset": 1},
    # At 2048 bits the same nine (40 rows, 40 words, 32 words), and three that
    # the 1024-bit copy unrolls: the modulus's and the out-of-line conversion
    # into radix 2^52 (39 limbs each), and the masked subtraction at the end
    # (32 words).
    "ct_rsa_ifma_pow_2048": {"counter loop": 12, "constant memset": 1},
    # Both 1024-bit exponentiations at once (`pow2_fixed::<24>`), twelve
    # loops, each over a public count: in `pow2_fixed` itself the window
    # loop, its four squarings, the dual kernel's rows and the columns
    # carried out of them, in the squarings and in the multiplication, and
    # each half's exponent mask and wipe of its work area; and in the
    # out-of-line product and the conversion out, one each, as
    # `ct_rsa_ifma_pow_1024` has. One `memset` zeroes both halves' work
    # areas. Read on 2026-12-07, rustc 1.100.0.
    "ct_rsa_ifma_pow2_1024": {"counter loop": 12, "constant memset": 1},
    # The same at 1536 bits (`pow2_fixed::<32>`, kernel `amm4x2`), thirteen:
    # nine in `pow2_fixed` itself (the 1024-bit copy has eight), and one each
    # in the out-of-line product (`amm4`'s rows), the out-of-line conversion
    # into radix 2^52, the dual kernel's rows and the conversion out. At 2048
    # bits (`pow2_fixed::<40>`, `amm5x2`) fourteen: the same, and the masked
    # subtraction at the end, which stays a loop there as in
    # `ct_rsa_ifma_pow_2048`. The columns' carry (`take2`) is a call with no
    # loop. One `memset` each. Read on 2026-12-08, rustc 1.100.0.
    "ct_rsa_ifma_pow2_1536": {"counter loop": 13, "constant memset": 1},
    "ct_rsa_ifma_pow2_2048": {"counter loop": 14, "constant memset": 1},
    # The 512-bit AES-GCM loops at AES-256 (round count 14, see the round-count
    # dispatch rule above): each `cmpq $10`/`cmpq $12` dispatch on the round
    # count, and the loop's back edge, the counter loop. Counted from the
    # emitted assembly: the sealing body of zmm32_groups has two sites, each
    # dispatching on 10 and on 12; the other bodies have one site.
    "ct_gcm_vaes512_seal": {"round-count dispatch": 2, "counter loop": 1},
    "ct_gcm_vaes512_open": {"round-count dispatch": 2, "counter loop": 1},
    "ct_gcm_vaes512x32_seal": {"round-count dispatch": 4, "counter loop": 1,
                               "loop-count guard": 1},
    "ct_gcm_vaes512x32_open": {"round-count dispatch": 2, "counter loop": 1},
    # The window reads into the caller's entry: each the loop over the
    # entries, rax counting them to a constant (`incq`/`cmpq $16`/`jne`, or
    # `addq $8`/`cmpq $256`/`jne` over the table's thirty-two) and indexing
    # the masks, the entry pointer stepping by a constant. Read on
    # 2026-12-05, rustc 1.100.0.
    "ct_p384_comb_select": {"counter loop": 1},
    "ct_p256_table_select": {"counter loop": 1},
    "ct_p256_window_select": {"counter loop": 1},
    "ct_p384_window_select": {"counter loop": 1},
    # One digit's addition in the multiplications on MULX/ADX: each reads
    # its window in one loop, rax counting the entries to a constant and
    # indexing the masks, the entry pointer stepping by a constant -- P-384's
    # affine window (`incq`/`cmpq $16`/`jne`, 96 bytes an entry, in
    # `AffineWindow::select` out of line), P-256's Jacobian one (the same, 96
    # bytes) and the generator table's (`addq $8`/`cmpq $256`/`jne`, 32
    # entries of 64 bytes). The digit decides only the masks. Read on
    # 2026-10-14.
    "ct_p384_ladder_add": {"counter loop": 1},
    # The start of P-384's multiplication: the same read of the affine
    # window, `AffineWindow::select`'s loop over its sixteen entries, before
    # the `top_zero` selects, which are straight-line. Read on 2026-12-05,
    # rustc 1.100.0.
    "ct_p384_mul_scalar_start": {"counter loop": 1},
    # The whole multiplication, in the BMI2+ADX build (X86_ADX_BUILD). Eight
    # loops, each over a count fixed in the source: the scalar's 48 bytes into
    # words (`cmpq $48`) and the recoding's 77 windows (`cmpq $385` on the bit
    # offset); the window's multiples, a doubling and an addition a pass
    # (`addq $2; cmpq $13; jb`, the counter in rax, spilled across the two
    # calls and reloaded: "spilled counters"); the window's normalisation,
    # forward over the sixteen Z (`addq $48; cmpq $768`) and back
    # (`addq $-48; cmpq $-48`); the digits (`decq %rbx; cmpq $2; ja`, around
    # the scan, the five doublings and the addition); the buffer's wipe
    # (`addq $56; cmpq $1008`); and the window read's sixteen entries, in
    # `AffineWindow::select_into` out of line. Twenty copies ("stack copy"),
    # each a constant length between frame addresses: the 133 digit bytes
    # into their wiped slot; sixteen of 144 bytes, the identity into each of
    # the window's Jacobian multiples; 2304 bytes, those multiples; two
    # memsets of 1536 bytes and a memcpy of 1536, the affine window's zeros
    # and the window. Read on 2026-12-06, rustc 1.100.0. Re-read the same day
    # with the three whole multiplications below in the same build, which
    # call `gentable::signed_digits_into` with two lengths and so leave it
    # out of line, its length a parameter: the scalar's bytes into words
    # become two findings (the pair's `addq $-2; jne` and its odd exit
    # `cmpq $1; je`), the recoding a third (`cmpq %rcx, %rsi`, the count from
    # the length), nine loops in all; the digits are written into their slot
    # with no copy, and the identity's copies are fifteen, nineteen in all.
    "ct_p384_mul_scalar": {"counter loop": 9, "stack copy": 19},
    # P-256's on MULX/ADX, in the same build (X86_ADX_BUILD): the recoding's
    # three loops, as above; the window's multiples, a doubling and an
    # addition a pass (`addq $2; cmpq $13; jb`); the digits (`decq %rbp;
    # cmpq $2; ja`, around the scan, the five doublings in place and the
    # addition); the window read's sixteen entries (`Window::select_into`,
    # `cmpq $16`). One copy: the sixteen Jacobian multiples into the window,
    # 1536 bytes between frame addresses. The scalar out of Montgomery form
    # (`Fn::from_mont`) and the complete addition are straight-line. Read on
    # 2026-12-06, rustc 1.100.0.
    "ct_p256_mul_scalar": {"counter loop": 6, "stack copy": 1},
    # The IFMA multiplications, in the same build: the recoding's three
    # loops; the digits (`decq; cmpq $2; ja`, around the scan, the five
    # doubling kernels and the addition kernel); the wipe of the window of
    # lane vectors (`addq $32; cmpq $4792` on P-256, `addq $56; cmpq $11472`
    # on P-384); and the window scan's sixteen entries (`scan_avx2`, `cmpq
    # $16`); on P-384 also `Fn::from_mont`'s six words (`incq; cmpq $6`), the
    # scalar out of Montgomery form. The window's multiples are unrolled.
    # Five copies each, constant lengths between frame addresses: memsets of
    # the kernels' spill space, the window's fifteen entries after the base
    # and the accumulator pair (4768, 2400 and 320 bytes on P-256; 11424,
    # 3840 and 512 on P-384), and two memcpys of one lane vector (160 bytes;
    # 256), the converted point into `base` and `base` into the window's
    # first entry. Read on 2026-12-06, rustc 1.100.0.
    "ct_p256_ifma_mul_scalar": {"counter loop": 6, "stack copy": 5},
    "ct_p384_ifma_mul_scalar": {"counter loop": 7, "stack copy": 5},
    # The generic windowed multiplication in the default build: the
    # recoding's three loops, as above; the digits (`decq; jne`, the counter
    # stepped last and tested against zero); the window read's sixteen
    # entries (`Window::select_into`, `cmpq $16`). On P-384 also the scalar
    # out of Montgomery form (`incq %rax; cmpq $6`, its counter spilled to
    # `112(%rsp)` across the row and reloaded: "spilled counters") and the
    # field's product and square out of line, each a row loop of six (`incq;
    # cmpq $6`, the counter spilled to the red zone), and 42 copies of one
    # 144-byte point between frame addresses (`movl $144, %edx; callq
    # *%rbp`, memcpy's GOT entry), the accumulator through each formula. The
    # window's multiples are unrolled. Read on 2026-12-06, rustc 1.100.0.
    "ct_p256_mul_scalar_generic": {"counter loop": 5},
    "ct_p384_mul_scalar_generic": {"counter loop": 8, "stack copy": 42},
    "ct_p256_ladder_add": {"counter loop": 1},
    "ct_p256_table_add": {"counter loop": 1},
    # AES-GCM: each loop's `decq; jne` back edge, the counter the fixed group
    # count (2 sealing, the first group being encrypted before the loop; 3
    # opening), written nowhere else in the loop.
    "ct_gcm_clmul8_seal": {"counter loop": 1},
    "ct_gcm_clmul8_open": {"counter loop": 1},
    # Keccak-f[1600] on eight states: the `dec`/`jnz` back edge over the twelve
    # passes of two rounds, the counter written nowhere else in the loop.
    "ct_keccak_x8_permute": {"counter loop": 1},
    # Poly1305's eight-lane IFMA run: the `dec`/`jnz` back edge over its
    # groups after the first (three of the probe's four), the counter written
    # nowhere else in the loop; never fewer than one, so no branch skips the
    # loop. (ChaCha20's sixteen-block AVX-512 group is straight-line and
    # needs no excuse; its loop over groups is Rust's, unrolled in the
    # two-group probe.)
    "ct_poly1305_ifma": {"counter loop": 1},
    # BLAKE3 on eight chunks: the `dec`/`jnz` back edge over the sixteen blocks
    # of a chunk, the counter written nowhere else in the loop.
    "ct_blake3_hash8": {"counter loop": 1},
    # ChaCha20's eight-block AVX2 kernel: the double-round loop, `movl $10,
    # %eax`/`decl %eax`/`jne`, ten double rounds over a fixed count, the
    # counter written nowhere else in the loop.
    "ct_chacha20_avx2_eight_blocks": {"counter loop": 1},
    # Short-message ChaCha20 AEAD kernels on AVX-512VL, AVX-512F and AVX2:
    # each runs ten double rounds (`mov $10; dec; jnz`) over a fixed count,
    # and the AVX-512VL / AVX-512F forms zero `ymm0..ymm5` / `zmm0..zmm5`
    # before returning (`X86_WIPED`). Read on 2026-12-10, rustc 1.100.0.
    "ct_chacha20_short_pair_vl": {"counter loop": 1},
    "ct_chacha20_short_pair_vl_xor": {"counter loop": 1},
    "ct_chacha20_short_quad": {"counter loop": 1},
    "ct_chacha20_avx2_short_pair": {"counter loop": 1},
    "ct_chacha20_avx2_short_pair_xor": {"counter loop": 1},
    # The same kernel with Poly1305 stitched in: the loop over the eight
    # double rounds that carry three Poly1305 blocks each, a fixed count, the
    # counter written nowhere else in the loop (the two that carry four are
    # written out before it).
    "ct_chacha20_avx2_eight_blocks_mac": {"counter loop": 1},
    # Keccak-f[1600] on four states, AVX2: the `addq $16`/`cmpq $192`/`jne`
    # back edge over the twelve passes of two rounds, `%rax` written nowhere
    # else in the loop.
    "ct_keccak_x4_permute": {"counter loop": 1},
    # The same on AVX-512VL, now the `ymm` form of the eight-state assembly
    # (`zmm::permute_x4`): the `decq`/`jne` back edge over the twelve passes of
    # two rounds, the counter written nowhere else in the loop.
    "ct_keccak_x4_permute_avx512vl": {"counter loop": 1},
    "ct_gcm_vaes256_seal": {"counter loop": 1},
    "ct_gcm_vaes256_open": {"counter loop": 1},
    # The AES-NI kernels, assembly since 2026-12-03 (aes/x86_asm.rs): the
    # `dec`/`jnz` back edge over the public count of groups of eight blocks
    # (or, for CBC's serial chains, of blocks), set by an immediate, the
    # counter written nowhere else. The single blocks' loop and both guards
    # are Rust `if`s on the length, which the probes' constant lengths fold
    # away; the one-block probes have no loop.
    "ct_aes256_aesni_encrypt8": {"counter loop": 1},
    "ct_aes256_aesni_decrypt8": {"counter loop": 1},
    "ct_aes256_aesni_ctr8": {"counter loop": 1},
    "ct_aes256_aesni_ctr128_8": {"counter loop": 1},
    "ct_aes256_aesni_cbc_decrypt8": {"counter loop": 1},
    "ct_aes256_aesni_cbc_encrypt4": {"counter loop": 1},
    "ct_aes256_aesni_cbc_mac4": {"counter loop": 1},
    "ct_aes256_aesni_xts8_encrypt": {"counter loop": 1},
    "ct_aes256_aesni_xts8_decrypt": {"counter loop": 1},
    "ct_aes256_aesni_ocb8_encrypt": {"counter loop": 1},
    "ct_aes256_aesni_ocb8_decrypt": {"counter loop": 1},
    # The 512-bit mode kernels (modes_x86_asm): each loop's `dec`/`jnz` back
    # edge over the public group count, the counter written nowhere else.
    "ct_aes256_vaes512_ctr": {"counter loop": 1},
    "ct_aes256_vaes512_ctr_le32": {"counter loop": 1},
    "ct_aes256_vaes512_xts_encrypt": {"counter loop": 1},
    "ct_aes256_vaes512_xts_decrypt": {"counter loop": 1},
    "ct_aes256_vaes512_cbc_decrypt": {"counter loop": 1},
    "ct_polyval_vpclmul512": {"counter loop": 1},
    # Their one-group forms: the same loop, entered with the count 1.
    "ct_aes256_vaes512_ctr_g1": {"counter loop": 1},
    "ct_aes256_vaes512_ctr_le32_g1": {"counter loop": 1},
    "ct_aes256_vaes512_xts_encrypt_g1": {"counter loop": 1},
    "ct_aes256_vaes512_xts_decrypt_g1": {"counter loop": 1},
    "ct_aes256_vaes512_cbc_decrypt_g1": {"counter loop": 1},
    "ct_polyval_vpclmul512_g1": {"counter loop": 1},
    # The IFMA multiplication's window read (`nist::ifma::scan_avx2`): the
    # loop over the sixteen entries, `incq %rax`/`cmpq $16, %rax`/`jne`, rax
    # indexing the masks and rdi stepping one entry (160 or 256 bytes). The
    # digit decides only the masks.
    "ct_p256_ifma_select": {"counter loop": 1},
    "ct_p384_ifma_select": {"counter loop": 1},
    # The vector-register clear: every conditional branch reads the cached
    # CPUID answers (`x86_state::CACHED`) or CPUID and XGETBV themselves, the
    # probe taking no input (the "cpu-feature dispatch" rule); the jumps
    # rejoin the paths of the detection, which is inlined twice, once for
    # each question asked. Read on 2026-12-05, rustc 1.100.0.
    "ct_vregs_wipe": {"cpu-feature dispatch": 21, "unconditional jump": 4},
    # The same loop read alone, the kernel called with the masks' address.
    "ct_p256_ifma_scan": {"counter loop": 1},
    "ct_p384_ifma_scan": {"counter loop": 1},
}

# Probe parameters the counter rule takes as public where a loop's count or
# bound is made from them: the argument register, by family, or, for a
# parameter passed on the stack, its eight bytes as the probe sees them on
# entry, `8(%rsp)` the first (`_STACK_ARGUMENT`). Every other argument of a
# probe holds a value the rule does not trust, so a count made from it is
# refused, as one loaded from memory is. A function the probe calls gets,
# for each argument register and each stack argument, what every call
# reaching it passes (`x86_bodies`). docs/CONSTANT_TIME.md, "Loops on x86-64".
X86_PUBLIC_ARGUMENTS = {
    # `exp_bits`, the exponent's length in bits, the fourth argument: the
    # window loop runs max(1, ceil(exp_bits / 4)) times (docs/CONSTANT_TIME.md,
    # "The IFMA exponentiation").
    "ct_rsa_ifma_pow_1024": ("c",),
    "ct_rsa_ifma_pow_1536": ("c",),
    "ct_rsa_ifma_pow_2048": ("c",),
    # The same `exp_bits`, shared by both halves of the CRT, here the seventh
    # argument and so the first on the stack: the window loop runs
    # max(1, ceil(exp_bits / 4)) times. The private operation passes
    # bits(p) + 64 (docs/CONSTANT_TIME.md, "A public parameter on the stack").
    "ct_rsa_ifma_pow2_1024": ("8(%rsp)",),
    # The same at 1536 and 2048 bits, RSA-3072's and RSA-4096's halves.
    "ct_rsa_ifma_pow2_1536": ("8(%rsp)",),
    "ct_rsa_ifma_pow2_2048": ("8(%rsp)",),
}

# On aarch64 one rule (A64Body, below) excuses loops over a public count, and
# only in the probes named here, each up to the number of findings it excused
# when they were read one by one (docs/CONSTANT_TIME.md, "The ARMv8
# backends"). A probe not named excuses nothing; one finding more than its
# ceiling fails. Counted per probe, following calls.
# Read on 2026-10-14, rustc 1.99.0.
AARCH64_EXCUSE_CEILINGS = {
    # Ed448 and X448: the loops of X86_EXCUSE_CEILINGS', as they compile
    # here. Re-read on 2026-12-03, rustc 1.100.0.
    "ct_ed448_fe_invert": {"counter loop": 3},
    "ct_ed448_select": {"counter loop": 1},
    "ct_ed448_signed_digits": {"counter loop": 1},
    "ct_ed448_mul_scalar": {"counter loop": 2},
    "ct_ed448_reduce": {"counter loop": 1},
    "ct_ed448_mul_add": {"counter loop": 5},
    "ct_x448_ladder": {"counter loop": 4},
    # P-521's ECDH multiplication on the 58-bit field: X86_EXCUSE_CEILINGS'
    # seven loops, as they compile here.
    "ct_p521_58_mul_scalar": {"counter loop": 7},
    # P-521's canonical 87-digit 6-bit signed recoding (`digits6_p521`): the
    # scalar's 66 bytes into words (`cmp x11, #66; b.ne`) and the 86 six-bit
    # windows (`b.ne`). Read on 2026-12-10, rustc 1.100.0.
    "ct_p521_digits6": {"counter loop": 2},
    # The window reads into the caller's entry (NIST_64): each the loop over
    # the entries, `add x8, x8, #8; cmp x8, #128` (or `#256`); `b.ne`, x8
    # the mask offset from zero. Read on 2026-12-05, rustc 1.100.0.
    "ct_p384_comb_select": {"counter loop": 1},
    "ct_p256_table_select": {"counter loop": 1},
    "ct_p256_window_select": {"counter loop": 1},
    "ct_p384_window_select": {"counter loop": 1},
    # The generic windowed multiplication (NIST_64): the digits, `subs x21,
    # x21, #1; b.ne`, the counter stepped last and tested against zero; the
    # recoding out of line, its bytes into words (`subs x12, x12, #1; b.ne`
    # on the length) and its windows (`add x10, x10, #1; cmp x10, #1; b.ne`,
    # x10 stepping up to 1); and the window read's sixteen entries (`add x8,
    # x8, #8; cmp x8, #128`). On P-384 also two six-word rows (`cmp x15, #48` and,
    # in `mont_mul_raw` out of line, `cmp x10, #48`; `add #8` each): the
    # scalar out of Montgomery form and the field's product. Read on
    # 2026-12-06, rustc 1.100.0.
    "ct_p256_mul_scalar_generic": {"counter loop": 4},
    "ct_p384_mul_scalar_generic": {"counter loop": 6},
    # The loop over the three groups of eight blocks: `subs x11, x11, #128;
    # b.ne` on the remaining length, x11 set to 384 before it.
    "ct_ghash_pmull_absorb8": {"counter loop": 1},
    # The loop over the four blocks: `add x8, x8, #64; cmp x8, #256; b.ne`,
    # x8 the block offset from zero; the sixteen round groups are unrolled.
    "ct_sha256_armv8_compress": {"counter loop": 1},
    # The block loop, `subs x8, x8, #128; b.ne` on the remaining length from
    # 256, and inside it the loop over four of the five round groups,
    # `subs x11, x11, #1; b.ne`, x11 set to 4 at the top of each block.
    "ct_sha512_armv8_compress": {"counter loop": 2},
    # P-384's portable field product and square (P384_FIELD): the loop over
    # the six words of b, one row of CIOS a pass, `add x11, x11, #8; cmp
    # x11, #48; b.ne`, x11 the byte offset into b from zero. Read on
    # 2026-12-06, rustc 1.100.0.
    "ct_p384_field_mul": {"counter loop": 1},
    "ct_p384_field_square": {"counter loop": 1},
    # Portable 64-bit post-quantum bit packing and unpacking (`PQ_ENCODE_64`):
    # one fixed-count loop over the 256 coefficients per probe. Read on
    # 2026-12-10, rustc 1.100.0.
    "ct_mlkem_byte_encode_12": {"counter loop": 1},
    "ct_mldsa_bit_pack_eta2": {"counter loop": 1},
    "ct_mldsa_bit_unpack_eta2": {"counter loop": 1},
    "ct_mldsa_bit_pack_eta4": {"counter loop": 1},
    "ct_mldsa_bit_unpack_eta4": {"counter loop": 1},
    "ct_mldsa_bit_pack_t0": {"counter loop": 1},
    "ct_mldsa_bit_unpack_t0": {"counter loop": 1},
    "ct_mldsa_bit_unpack_y18": {"counter loop": 1},
    "ct_mldsa_bit_unpack_y20": {"counter loop": 1},
}

# Loads and stores, which do not set the flags a conditional branch reads, and
# so may sit between the comparison and the branch.
_MEMORY = re.compile(r"(?:ldr|str|ldm|stm)[a-z]*(?:\.w)?")
_THUMB_COND = re.compile(
    r"b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(?:\.w)?")
_LOCAL_LABEL = re.compile(r"\.L[\w.$]+")


def bodies(assembly, required=SYMBOLS):
    """Read ELF function boundaries; missing/aliased bodies fail closed.

    Probes, and every symbol the file declares a function with `.type`, so
    that a call from a probe can be followed into a body in the same file.
    Every symbol in `required` must have a body.
    """
    functions = set(required) | set(re.findall(
        r"^\s*\.type\s+([^\s,]+)\s*,\s*[@%]function", assembly, re.MULTILINE))
    result = {}
    current = None
    for line in assembly.splitlines():
        label = re.fullmatch(r"([^\s:]+):", line.strip())
        if label and label[1] not in functions:
            label = None
        if label:
            name = label[1]
            if name in result:
                raise ValueError(f"duplicate symbol {name}")
            if current:
                raise ValueError(f"unterminated function {current}")
            current = name
            result[current] = []
        elif current:
            if re.match(r"\s*\.size\s+" + re.escape(current) + r"\s*,", line):
                current = None
            else:
                result[current].append(line)
    if current:
        raise ValueError(f"unterminated function {current}")
    missing = set(required) - result.keys()
    if missing:
        raise ValueError("missing probe bodies: " + ", ".join(sorted(missing)))
    return result


def forbidden(line, target):
    # Strip comments without treating ARM immediates (#) as comments.
    line = re.split(r"\s+(?:@|//|# )", line, maxsplit=1)[0].strip()
    if not line or line.startswith(".") or line.endswith(":"):
        return False
    fields = line.split(None, 1)
    mnemonic = fields[0].lower()
    if target.startswith("riscv32") and mnemonic.startswith("c."):
        mnemonic = mnemonic[2:]
    op = mnemonic.split(".")[0]
    operands = fields[1].strip() if len(fields) == 2 else ""
    if target.startswith("x86_64"):
        return (op.startswith(("j", "loop", "call"))
                or re.fullmatch(r"i?div[bwlq]?", op) is not None)
    if target.startswith("thumb"):
        # bx lr is a return. ARM IT blocks are predication, not branches;
        # this check does not claim to establish instruction-level timing.
        if op == "bx" and operands == "lr":
            return False
        return (op in {"b", "bl", "blx", "bx", "cbz", "cbnz", "tbb", "tbh"}
                or re.fullmatch(r"b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)", op) is not None
                or op in {"sdiv", "udiv"})
    if target.startswith("aarch64"):
        # Everything that transfers control but `ret`: conditional branches
        # (b.<cond>, cbz/cbnz, tbz/tbnz), direct and indirect jumps and calls,
        # and their pointer-authenticated forms. And division.
        if op == "ret" and not operands:
            return False
        return (mnemonic in {"b", "bl", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz",
                             "sdiv", "udiv", "svc", "hvc", "smc", "eret"}
                or re.fullmatch(r"b\.\w+|bc\.\w+|br\w+|blr\w+|ret\w+", mnemonic) is not None)
    if target.startswith("riscv32"):
        return (op.startswith(("div", "rem"))
                or op in {"call", "tail", "jal", "jalr", "j", "jr"}
                or re.fullmatch(r"b(?:eq|ne|lt|ge|gt|le)(?:u|z)?", op) is not None)
    raise ValueError(f"unsupported target {target}")


# x86's moves of a vector's sign bits into a general register: `movmskps`,
# `movmskpd`, `pmovmskb` and their VEX forms. None is on Intel's list of
# instructions with data-operand-independent timing, and they are how a
# compiler that has tested words in the vector unit brings the verdict back
# (`pcmpeqd` then `movmskps`, for a field element's test for zero). No probe
# has one; docs/CONSTANT_TIME.md says so, and this keeps it true. Rejected in
# every x86-64 probe and everything it calls, and never excused.
_MASK_MOVE = re.compile(r"v?p?movmsk(?:ps|pd|b)[lq]?")


def mask_move(line, target):
    if not target.startswith("x86_64"):
        return False
    line = re.split(r"\s+(?:#|//)", line, maxsplit=1)[0].strip()
    fields = line.split(None, 1)
    return bool(fields) and _MASK_MOVE.fullmatch(fields[0].lower()) is not None


def called(line, target, defined):
    """The function a call or tail call names, if its body is in this file.

    A call into a body the checker can read is followed rather than
    rejected, and the callee is held to the same rules. A call to anything
    else -- a runtime-library routine, a register -- stays forbidden: its
    instructions are not here to inspect.
    """
    line = re.split(r"\s+(?:@|//|# )", line, maxsplit=1)[0].strip()
    fields = line.split(None, 1)
    if len(fields) != 2:
        return None
    mnemonic = fields[0].lower()
    if target.startswith("riscv32") and mnemonic.startswith("c."):
        mnemonic = mnemonic[2:]
    op = mnemonic if target.startswith("aarch64") else mnemonic.split(".")[0]
    operand = fields[1].strip().removesuffix("@PLT")
    calls = {
        "x86_64": {"call", "callq", "jmp", "jmpq"},
        "thumb": {"bl", "b"},
        "riscv32": {"call", "tail"},
        "aarch64": {"bl", "b"},
    }
    family = next(prefix for prefix in calls if target.startswith(prefix))
    if op in calls[family] and operand in defined:
        return operand
    return None


def instructions_of(lines):
    return [line for line in lines if line.strip()
            and not line.strip().startswith((".", "#", "@", "//"))
            and not line.strip().endswith(":")]


def _split(line):
    line = re.split(r"\s+(?:@|//|# )", line, maxsplit=1)[0].strip()
    fields = line.split(None, 1)
    op = fields[0].lower() if fields else ""
    if op.startswith("c."):
        op = op[2:]
    operands = [o.strip() for o in fields[1].split(",")] if len(fields) == 2 else []
    return op, operands


def _previous(ins, i, count, skip=None):
    """Up to `count` instructions before `i`, nearest first, passing over any
    that `skip` matches."""
    found = []
    j = i - 1
    while j >= 0 and len(found) < count:
        op, operands = _split(ins[j])
        if not (skip and skip.fullmatch(op)):
            found.append((op, operands))
        j -= 1
    return found


_POOL_DATA = re.compile(r"\.(?:p2align|align|long|short|byte|word|zero)\b")


def pool_jumps(lines):
    """Indices, into `instructions_of(lines)`, of Thumb unconditional jumps
    over a literal pool: `b L` where everything between it and `L:` is
    constant-pool data -- `.LCPI` labels, alignment and data directives.

    Thumb-1 can only load a 32-bit constant from memory near the code, so
    the compiler parks constants mid-function and jumps over them to the
    very next instruction. Such a jump has one target and no condition, and
    whether it is taken depends on nothing.
    """
    found = set()
    index = -1
    for r, line in enumerate(lines):
        text = line.strip()
        if not text or text.startswith((".", "#", "@", "//")) or text.endswith(":"):
            continue
        index += 1
        op, operands = _split(line)
        if op not in {"b", "b.n"} or len(operands) != 1 or not _LOCAL_LABEL.fullmatch(operands[0]):
            continue
        for following in lines[r + 1:]:
            t = following.strip()
            if t == operands[0] + ":":
                found.add(index)
                break
            if not t or _POOL_DATA.match(t) or re.fullmatch(r"\.LCPI[\w.$]+:", t):
                continue
            break
    return found


def excuse(target, ins, i):
    """The rule that excuses the finding at `ins[i]`, or None.

    Applied only to P-256 probes on 32-bit targets; see EXCUSE_CEILINGS.
    """
    op, operands = _split(ins[i])
    if target.startswith("thumb"):
        if op in {"b", "b.w"} and len(operands) == 1 and _LOCAL_LABEL.fullmatch(operands[0]):
            return "unconditional jump"
        if _THUMB_COND.fullmatch(op) and len(operands) == 1 and _LOCAL_LABEL.fullmatch(operands[0]):
            before = _previous(ins, i, 2, _MEMORY)
            imm = re.compile(r"#\d+")
            # Cortex-M4: a counter decremented by a constant, then tested.
            if (before and before[0][0] == "subs" and len(before[0][1]) == 2
                    and imm.fullmatch(before[0][1][1])):
                return "counter loop"
            # Cortex-M0: a counter stepped by a constant, then compared with
            # a constant.
            if (len(before) == 2 and before[0][0] == "cmp" and before[1][0] == "adds"
                    and len(before[0][1]) == 2 and len(before[1][1]) == 2
                    and before[0][1][0] == before[1][1][0]
                    and imm.fullmatch(before[0][1][1]) and imm.fullmatch(before[1][1][1])):
                return "counter loop"
        return None
    if target.startswith("riscv32"):
        if op == "j" and len(operands) == 1 and _LOCAL_LABEL.fullmatch(operands[0]):
            return "unconditional jump"
        before = _previous(ins, i, 3)
        if (re.fullmatch(r"b(?:eq|ne|lt|ge|ltu|geu)", op) and len(operands) == 3
                and _LOCAL_LABEL.fullmatch(operands[2])):
            # A loop that runs until a pointer reaches the end of a stack
            # array: one operand is that bound, sp plus a constant.
            for prev_op, prev in before:
                if (prev_op == "addi" and len(prev) == 3 and prev[1] == "sp"
                        and prev[0] in operands[:2] and re.fullmatch(r"-?\d+", prev[2])):
                    return "stack-bound loop"
            return None
        if op == "call" and operands == ["memset"]:
            # A constant length, written into the stack.
            length = any(p == "li" and len(a) == 2 and a[0] == "a2"
                         and re.fullmatch(r"\d+", a[1]) for p, a in before)
            dest = any(p == "addi" and len(a) == 3 and a[0] == "a0" and a[1] == "sp"
                       for p, a in before)
            if length and dest:
                return "constant memset"
        return None
    return None


# --- x86-64: loops over a public count -------------------------------------
#
# The rules below excuse five shapes in x86-64 code, and only in the probes
# X86_EXCUSE_CEILINGS names, each up to its own count. They read AT&T syntax,
# which is what rustc emits, inline assembly included; a body that switches to
# Intel syntax gets no excuse at all.
#
# "counter loop": a conditional branch that is a back edge or an exit of a
# natural loop (found from the control-flow graph by dominators, so every
# block on a path between two visits to the loop's header is in it), whose
# condition is a loop counter's: `jrcxz`/`jecxz` on rcx, or a `jcc` whose flags
# come, within its own basic block, from `inc`/`dec`/`add $imm`/`sub $imm` of a
# register, `cmp $imm` or `test` of a register, or `cmp` of two registers. The
# register must be a counter of that loop: every instruction in the loop that
# writes it is `inc`, `dec`, `add $imm`, `sub $imm` or `lea imm(r), r` on it, and
# at least one does. For `cmp` of two registers the other must not be written
# anywhere in the loop. A loop with a call in it excuses nothing, except a
# direct call to a function whose body is in the same file and whose name is
# Rust-mangled (`_R`, `_ZN`): the gate follows that call and holds the callee
# to the same checks, and the compiler built the callee under the System V
# ABI, which preserves rbx, rbp, r12 to r15 and rsp, so such a call is taken
# to write the other general-purpose registers and nothing else. A counter in
# a preserved register survives it. A symbol named by hand, as `global_asm!`
# or a `#[no_mangle]` function defines one, is not taken on trust: nothing
# checks that it keeps the ABI.
#
# "unconditional jump": `jmp` to a label in the same function. It has no
# condition; which path reaches it is decided by the branches that are checked.
#
# "constant memset": a call to `memset` whose length was loaded as a constant
# into rdx, value zeroed in rsi, and destination computed as rsp plus a
# constant in rdi (`leaq imm(%rsp)`, or `movq %rsp` for an offset of zero),
# all in the call's own basic block.
#
# "round-count dispatch": a `je` or `jne` immediately after `cmp $10, reg` or
# `cmp $12, reg`, in the same basic block. The 512-bit AES-GCM kernels take
# the round count at run time, and test it inside their AES rounds, for AES-192
# (12 rounds) and AES-128 (10). The round count is the key length's, which is
# public, and the four probes that run those kernels fix it at 14 (AES-256), so
# the dispatch never takes the 10- or 12-round branches, and the gate does not
# read those paths. Only the four probes listed under this rule in
# X86_EXCUSE_CEILINGS get it; any other compare-and-branch is not excused.
#
# "loop-count guard": a `je` or `jne` in a block outside a loop, immediately
# after `dec r` or `sub $1, r`, where `r` is a counter of that loop (every write
# in the loop is a constant step, and the back edge's condition is `dec r` or
# `sub $1, r` too), and whose target begins after the back edge, so that a
# count of one (zero after the decrement) skips the loop. The count is the message length's in whole groups,
# which is public. The skip is taken only when the count is one, and the probe
# fixes it at two groups, so the gate never reads that path. Only the probes
# listed under this rule in X86_EXCUSE_CEILINGS get it. It is not taken for a branch into the loop, nor
# for a branch within a loop (its block and target share one), nor for one
# whose register is not the loop's counter.
#
# "cpu-feature dispatch": a conditional branch to a label in the same body, in
# a body that takes no input (`X86Body._input_free`): its only memory operand
# is the cache of CPUID answers (`ic_core::x86_state::CACHED`, RIP-relative),
# it pushes and pops nothing but the stack-alignment pair of a function that
# makes a call (`pushq %rax` first, a pop into a caller-saved register just
# before a return), it calls nothing but a body in the same file that itself
# takes no input, by this same definition, and on no path does it read an
# argument register (rdi, rsi, rdx, rcx, r8, r9, xmm0 to xmm7) before writing
# all of it (a write of 8 or 16 bits leaves the rest of the register
# unwritten; what a callee writes is taken as nothing). What such a body
# branches on is a constant, CPUID's or XGETBV's output, or the cache of them,
# all of which describe the CPU and none of which a caller supplies. Taken
# for the vector-register clear (`ct_vregs_wipe`), which asks whether the CPU
# has AVX and AVX-512F and, where the build lacks AVX-512F, calls the
# AVX-512 part as a function of its own; and only in the probes listed under
# it.
#
# "stack copy": a call to `memcpy` or `memset` -- by name, through its GOT
# entry, or `callq *%r` where on every path to the call `r` holds what `movq
# memcpy@GOTPCREL(%rip), %r` (or memset's) loaded -- whose length is a constant
# moved into rdx in the call's own basic block, whose destination rdi (and, for
# memcpy, source rsi) holds on every path the stack pointer plus an offset
# that only constants were added to (`leaq imm(%rsp)`, `movq` of such a
# register, `addq`/`subq $imm` to one), and, for memset, whose value rsi is
# zeroed in the block. Found by a forward dataflow over the control-flow
# graph, in which a call to a Rust function in the file, or to memcpy or
# memset, keeps the callee-saved registers and loses the rest, and any other
# call or instruction whose writes this cannot list loses everything. The
# length and the addresses are then public: an offset is a sum of constants
# along the path taken, and the path is decided by the branches, which the
# other rules read. The bytes copied may be secret; what memcpy and memset do
# with them is taken, as for "constant memset", not to depend on them. Such a
# call also counts, inside a loop, as writing the caller-saved registers and
# nothing else, as a Rust function's does. Only in the probes listed under it.
#
# "spilled counters", part of "counter loop": where register pressure across
# the calls in a loop makes the compiler keep its counter in a stack slot and
# use the register for other values in between, a write to the register other
# than a constant step does not disqualify it, provided a forward dataflow
# over the loop shows that the register holds the counter at the instruction
# whose flags the branch reads and on every edge back to the header. On
# entry to the header either the register holds it, or the slot does and no
# register is assumed to; every edge back must hold at least what was
# assumed. A constant step keeps what a register holds, a reload `movq
# off(%rsp), %r64` from the slot gives that register what the slot holds,
# and anything else loses it; the slot holds the counter after a store of a
# whole register that holds it, which may be another register reloaded from
# the slot, and loses it at any other store that names those bytes by `%rsp`
# and an offset. (The slot-first start is SHA-512's two-block kernel, whose
# second loop keeps its offset only in the slot, reloading it into a free
# register for each address.) Any store the frame dataflow below places on
# the slot -- by an index, through another register holding a frame address,
# in a call that writes through an address passed to it -- loses it too, and
# a slot whose address escapes is refused outright. The counter's value on
# every edge into the loop, from the register or from the slot, must be
# public ("Where a counter starts"). The loop may not move the stack pointer.
# A counter whose only writes are constant steps needs none of the slot
# tracking, but its start is held to the same requirement.

_X86_FAMILIES = {}
for _fam, _names in {
    "a": ("rax", "eax", "ax", "al", "ah"), "b": ("rbx", "ebx", "bx", "bl", "bh"),
    "c": ("rcx", "ecx", "cx", "cl", "ch"), "d": ("rdx", "edx", "dx", "dl", "dh"),
    "si": ("rsi", "esi", "si", "sil"), "di": ("rdi", "edi", "di", "dil"),
    "bp": ("rbp", "ebp", "bp", "bpl"), "sp": ("rsp", "esp", "sp", "spl"),
}.items():
    for _n in _names:
        _X86_FAMILIES[_n] = _fam
for _k in range(8, 16):
    for _suffix in ("", "d", "w", "b"):
        _X86_FAMILIES[f"r{_k}{_suffix}"] = f"r{_k}"


def _family(operand):
    """The general-purpose register an operand names, as its 64-bit family, or
    None for anything else: an immediate, memory, a vector register."""
    if not operand.startswith("%"):
        return None
    return _X86_FAMILIES.get(operand[1:].lower())


def _att_operands(text):
    """Operands of an AT&T instruction, split at commas outside parentheses."""
    parts, depth, current = [], 0, ""
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        parts.append(current.strip())
    return parts


def _att(line):
    """(mnemonic, operands) of an AT&T line, comments removed."""
    line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
    fields = line.split(None, 1)
    op = fields[0].lower() if fields else ""
    return op, (_att_operands(fields[1]) if len(fields) == 2 else [])


_IMM = re.compile(r"\$-?(?:0x[0-9a-f]+|\d+)")
_JCC = re.compile(r"j(?:n?[abceglopsz]|n?[abgl]e|p[eo])")
# Mnemonics that read every operand and write none.
_READ_ONLY = re.compile(r"(?:cmp|test|bt|u?comis|vu?comis|v?ptest|vtestp|push|prefetch|nop)\w*")
# Instructions that write no flags, which may sit between the instruction that
# sets the flags and the branch that reads them. Anything not listed ends the
# search, and so excuses nothing.
_NO_FLAGS = re.compile(
    r"mov\w*|cmov\w+|lea[wlq]?|mulx[lq]?|(?:shl|shr|sar|ror)x[lq]?|set\w+|nop\w*"
    r"|bswap[lq]?|xchg[bwlq]?|push[wq]?|pop[wq]?|prefetch\w*"
    r"|p(?:and|andn|or|xor|shufd|unpck\w+|add[bwdq]|sub[bwdq]|s[lr]l[wdq]|sra[wd])"
    r"|v(?!u?comis|ptest|testp)\w+")
_IMPLICIT = {
    "cqto": {"d"}, "cqo": {"d"}, "cltd": {"d"}, "cdq": {"d"}, "cwtd": {"d"},
    "cltq": {"a"}, "cdqe": {"a"}, "cwtl": {"a"}, "cbtw": {"a"},
    "cpuid": {"a", "b", "c", "d"}, "rdtsc": {"a", "d"}, "rdtscp": {"a", "c", "d"},
    "xgetbv": {"a", "d"}, "syscall": {"a", "c", "r11"}, "lahf": {"a"}, "xlatb": {"a"},
    "rdmsr": {"a", "d"}, "rdpmc": {"a", "d"}, "rdpkru": {"a", "d"},
    "leave": {"bp"}, "leaveq": {"bp"}, "enter": {"bp"}, "enterq": {"bp"},
}
# Instructions without operands that write no general-purpose register. Any
# other instruction without operands is assumed to write anything.
_NULLARY = {"nop", "ud2", "int3", "hlt", "pause", "lfence", "mfence", "sfence", "clc",
            "stc", "cmc", "cld", "std", "sahf", "vzeroupper", "vzeroall", "endbr64"}


# What a direct call to a compiled Rust function in the same file may write:
# the System V caller-saved registers, and on AArch64 x0 to x18 and the link
# register.
_RUST_MANGLED = ("_R", "_ZN")
_X86_CALL_WRITES = frozenset({"a", "c", "d", "si", "di", "r8", "r9", "r10", "r11"})
_A64_CALL_WRITES = frozenset({f"x{k}" for k in range(19)} | {"x30"})


def _writes(op, operands):
    """Register families an AT&T instruction may write; None if it may write
    registers this cannot list (a call, a string instruction, an interrupt)."""
    if (op.startswith(("call", "rep", "int", "loop"))
            or re.fullmatch(r"(?:movs|stos|lods|scas|cmps)[bwlq]?", op) and not operands):
        return None
    if op.startswith(("j", "ret")):
        return set()
    if not operands and op not in _IMPLICIT and op not in _NULLARY:
        return None
    written = set(_IMPLICIT.get(op, ()))
    if op.startswith(("push", "pop", "leave", "enter")):
        written.add("sp")
    if re.fullmatch(r"cmpxchg\w*", op):
        return written | {"a", "d"} | {f for f in map(_family, operands[-1:]) if f}
    if _READ_ONLY.fullmatch(op) and not re.fullmatch(r"bt[src][wlq]?", op):
        return written
    if re.fullmatch(r"i?(?:mul|div)[bwlq]?", op) and len(operands) == 1:
        return written | {"a", "d"}
    targets = operands[-1:]
    if re.fullmatch(r"mulx[lq]?", op):
        targets = operands[-2:]
    elif re.fullmatch(r"(?:xchg|xadd)[bwlq]?", op):
        targets = operands
    return written | {f for f in map(_family, targets) if f}


def _step(op, operands):
    """The family a constant step writes: `inc r`, `dec r`, `add $imm, r`,
    `sub $imm, r`, `lea imm(r), r`. None for anything else."""
    if re.fullmatch(r"(?:inc|dec)[lq]", op) and len(operands) == 1:
        return _family(operands[0])
    if re.fullmatch(r"(?:add|sub)[lq]", op) and len(operands) == 2 and _IMM.fullmatch(operands[0]):
        return _family(operands[1])
    if re.fullmatch(r"lea[lq]", op) and len(operands) == 2:
        m = re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)\((%\w+)\)", operands[0])
        if m and _family(m[1]) and _family(m[1]) == _family(operands[1]):
            return _family(operands[1])
    return None


_RSP_SLOT = re.compile(r"(-?\d+)?\(%rsp\)")
# An argument passed on the stack, named by where it lies on entry, above the
# return address: `8(%rsp)` the first, `16(%rsp)` the second.
_STACK_ARGUMENT = re.compile(r"([1-9]\d*)\(%rsp\)")


def _stack_argument(name):
    """The entry offset of the stack argument `name` (`_STACK_ARGUMENT`), a
    positive multiple of eight; None for a register family or anything else."""
    m = _STACK_ARGUMENT.fullmatch(name)
    return int(m[1]) if m and int(m[1]) % 8 == 0 else None


# The one-operand widening multiplies, which read their operand and write
# rdx:rax: see `_writes_slot`.
_MUL_READS = re.compile(r"i?mul[bwlq]?")
# The 64-bit name of each general-purpose register family.
_QWORD = {"a": "%rax", "b": "%rbx", "c": "%rcx", "d": "%rdx", "si": "%rsi", "di": "%rdi",
          "bp": "%rbp", "sp": "%rsp", **{f"r{k}": f"%r{k}" for k in range(8, 16)}}


def _spill_reload(op, operands, family):
    """The offset of the stack slot an instruction reloads `family` from,
    whole: `movq off(%rsp), %r64`. None for anything else."""
    if op == "movq" and len(operands) == 2 and operands[1] == _QWORD.get(family):
        m = _RSP_SLOT.fullmatch(operands[0])
        if m:
            return int(m[1] or 0)
    return None


def _writes_slot(op, operands, slot):
    """Whether an instruction stores into any of the eight bytes at
    `slot(%rsp)`, by naming the stack pointer and an offset. A store that
    reaches them some other way -- indexed, or through another register --
    is the frame dataflow's (`X86Body._frame`): see "spilled counters". A
    one-operand `mul` or `imul` names its memory operand to read it, a
    multiplicand, and stores nothing there: it writes rdx:rax. An exchange
    stores into whichever of its operands is memory."""
    return any(at < slot + 8 and slot < at + size
               for at, size in (_rsp_offset(x, op, operands) for x in _stored(op, operands))
               if at is not None)


# Instructions that store into either operand.
_EXCHANGE = re.compile(r"(?:xchg|xadd)[bwlq]?")


def _stored(op, operands):
    """The memory operands an AT&T instruction stores into: the last operand,
    or for an exchange any operand, where it is memory; none for an
    instruction that only reads (`cmp`, `test`, `push`), a one-operand
    multiply or divide, which reads its operand, or a jump or call."""
    if (not operands or _READ_ONLY.fullmatch(op) or op.startswith(("j", "call"))
            or re.fullmatch(r"i?(?:mul|div)[bwlq]?", op) and len(operands) == 1):
        return []
    targets = operands if _EXCHANGE.fullmatch(op) else operands[-1:]
    return [x for x in targets if "(" in x]


def _store_size(op, operands):
    """Bytes a store may write: a move's from its source or suffix, an
    exchange's from its suffix; anything else is taken to be as wide as a
    vector store can be."""
    store = _x86_store(op, operands)
    if store:
        return store[0]
    if _EXCHANGE.fullmatch(op):
        return _X86_STORE_SIZE.get(op[-1], 8)
    return 64


def _rsp_offset(operand, op, operands):
    """(offset, size) of a store at `off(%rsp)`; (None, None) otherwise."""
    m = _RSP_SLOT.fullmatch(operand)
    return (int(m[1] or 0), _store_size(op, operands)) if m else (None, None)


# --- Where a counter starts, and what its bound is -------------------------
#
# A forward dataflow over a whole function body (`X86Body._frame`) records,
# for each general-purpose register and each eight-byte stack slot stored
# whole, where its value may have come from: "const", made in registers from
# immediates alone; "arg", made from an argument register or a stack argument
# that holds a public value on entry (X86_PUBLIC_ARGUMENTS for a probe's own
# parameters, or, for a function the probe calls, whatever every call reaching
# it passes), or from that and constants; "other", anything else -- a load
# from memory, a vector register, a call's result, a register the caller
# left. A stack argument is a slot above the return address, `8(%rsp)` on
# entry the first, followed as the slots the function stores are; a call or
# tail jump passes on, as its callee's stack arguments, the public slots at
# and above the stack pointer (`_stack_arguments`). Register
# arithmetic unions its inputs, and so does a `cmov`, `set` or `adc` with the
# instruction that set the flags it reads. The counter rule requires both
# the counter's value and the compared register's, on every edge into the
# loop, to be "const" or "arg".
#
# The same dataflow follows the stack pointer, a lower bound on each value
# where moves of immediates and constant steps give one, and which registers
# may hold an address in the frame (a copy of rsp, a `lea` from it). It lists
# the frame bytes each store may reach: `off(%rsp)` exactly, an indexed
# `off(%rsp,%r,s)` from `off + s * lo(r)` up where `r` has a lower bound and
# anywhere otherwise, and the same through a register holding a frame
# address, and a store through a pointer stepped in a counted loop between
# its start and its value after the last iteration (`_loop_spans`). A call
# to a Rust function in the file is read for what it stores
# through each argument register (`_writes_through`), and those stores are
# placed relative to the address the call passes; `memcpy` and `memset`
# write their constant length at rdi. An address stored to memory, passed to
# any other call, or passed to a function that may keep it, escapes, and
# every slot from it up is out of the dataflow's sight from then on, and from
# the start: a callee, or a store through a pointer loaded back, could write
# it. An exchange (`xchg`, `xadd`) stores into both its operands.
# A slot's value is not followed, and a spilled counter's slot is refused,
# where it escapes. The address of an object is taken to reach the object,
# which lies above it; compiled code does not derive a pointer below the
# object it points into, nor past its end, so an address below the return
# address, in an object of the function's own frame, does not reach its
# stack arguments.

_PUBLIC = frozenset({"const", "arg"})
_CONST = frozenset({"const"})
_OTHER = frozenset({"other"})
_GPRS = ("a", "b", "c", "d", "si", "di", "bp", *(f"r{k}" for k in range(8, 16)))
# Instructions that read the flags as a value.
_FLAG_READS = re.compile(r"cmov\w+|set\w+|adc\w*|sbb\w*|rc[lr]\w*|adox\w*|pushf\w*|lahf")
# Instructions that set every flag a `cmov`, `set` or `adc` reads from their
# operands alone (`adc` and `sbb` from the carry too).
_FLAGS_FROM_OPERANDS = re.compile(r"(?:cmp|test|add|sub|adc|sbb|and|or|xor|neg)[bwlq]?")
# Instructions that write a register from `rax` (and set rdx from its sign).
_SIGN_EXTEND = {"cqto", "cqo", "cltd", "cdq", "cwtd", "cltq", "cdqe", "cwtl", "cbtw"}
# A 32-bit register name: a write to it clears the upper half.
_DWORD = re.compile(r"%(?:e(?:ax|bx|cx|dx|si|di|bp)|r(?:8|9|1[0-5])d)")
_VECTOR_OPERAND = re.compile(r"%(?:[xyz]mm\d+|k[0-7]|mm\d|st)\b")
_X86_MEMORY = re.compile(r"([^(]*)\((%\w+)?(?:,(%\w+)?(?:,(\d+))?)?\)")


def _memory(operand):
    """(displacement, base, index, scale) of an AT&T memory operand, families
    for registers; the displacement None where it is a symbol, the base None
    where it is `%rip` or absent. None for anything that is not memory."""
    m = _X86_MEMORY.fullmatch(operand)
    if not m:
        return None
    text = m[1].strip()
    if not text:
        disp = 0
    elif re.fullmatch(r"-?\d+", text):
        disp = int(text)
    elif re.fullmatch(r"-?0x[0-9a-f]+", text):
        disp = int(text, 16)
    else:
        disp = None
    return (disp, _family(m[2]) if m[2] else None, _family(m[3]) if m[3] else None,
            int(m[4] or 1))


def _immediate(operand):
    text = operand[1:]
    return int(text, 16) if re.fullmatch(r"-?0x[0-9a-f]+", text) else int(text)


class _Frame:
    """The state of `X86Body._frame` at one point: `org` and `lo` per register
    family (where its value may have come from; a lower bound on it, signed,
    where one is known), `flags` (where they may have come from), `sp` (the
    stack pointer as (epoch, offset), an epoch starting at the entry and at
    each `and` of it; None where unknown), `slots` ((epoch, offset) of an
    eight-byte slot stored whole -> (org, lo)), `alias` (register family ->
    the address it may hold, (epoch, offset, exact): an address in this
    frame, or, in the epoch ("arg", family), in whatever an argument register
    pointed to on entry; not exact where it may be any address from that
    offset up, the offset None where it may be anywhere in the epoch; "?"
    where not even the epoch is known). A path that leaves a register without
    an address leaves it as the other path has it: it then reaches that
    memory or none."""

    __slots__ = ("org", "lo", "flags", "sp", "slots", "alias")

    def __init__(self, org, lo, flags, sp, slots, alias):
        self.org, self.lo, self.flags = org, lo, flags
        self.sp, self.slots, self.alias = sp, slots, alias

    def copy(self):
        return _Frame(dict(self.org), dict(self.lo), self.flags, self.sp, dict(self.slots),
                      dict(self.alias))

    def __eq__(self, other):
        return (self.org == other.org and self.lo == other.lo and self.flags == other.flags
                and self.sp == other.sp and self.slots == other.slots
                and self.alias == other.alias)

    def join(self, new):
        """What holds on both paths: origins united, a lower bound kept only
        where the new path's is no lower (a loop that steps a value down loses
        it at once, so that this ends), a slot only where both paths stored it,
        an address that differs between them unplaced."""
        org = {f: self.org.get(f, _OTHER) | new.org.get(f, _OTHER)
               for f in set(self.org) | set(new.org)}
        lo = {f: self.lo[f] for f in set(self.lo) & set(new.lo) if new.lo[f] >= self.lo[f]}
        slots = {}
        for k in set(self.slots) & set(new.slots):
            (oa, la), (ob, lb) = self.slots[k], new.slots[k]
            slots[k] = (oa | ob, la if la is not None and lb is not None and lb >= la else None)
        alias = {}
        for f in set(self.alias) | set(new.alias):
            a, b = self.alias.get(f), new.alias.get(f)
            if a is None or b is None or a == b:
                alias[f] = b if a is None else a
            elif a == "?" or b == "?" or a[0] != b[0]:
                alias[f] = "?"
            elif a[1] is None or b[1] is None or b[1] < a[1]:
                alias[f] = (a[0], None, False)
            else:
                alias[f] = (a[0], a[1], False)
        return _Frame(org, lo, self.flags | new.flags, self.sp if self.sp == new.sp else None,
                      slots, alias)


def _argument_epoch(epoch):
    return isinstance(epoch, tuple) and epoch[0] == "arg"


def _unite_arguments(a, b):
    """What two calls pass, {argument: origins}, united; an argument one of
    them does not list (a stack argument it does not pass public) is "other"."""
    return {f: a.get(f, _OTHER) | b.get(f, _OTHER) for f in set(a) | set(b)}


def _hits(region, key):
    """Whether a store's `region` (see `X86Body._frame_step`) may reach any
    of the eight bytes of the slot `key`, (epoch, offset). Two epochs of the
    frame may overlap, and so may what two arguments point to; the frame and
    what an argument pointed to on entry, which the frame lies below, do not."""
    kind = region[0]
    if kind == "any":
        return True
    epoch, at = region[1]
    if epoch != key[0]:
        return _argument_epoch(epoch) == _argument_epoch(key[0])
    if at is None:
        return True
    if kind == "at":
        return region[1][1] < key[1] + 8 and key[1] < region[1][1] + region[2]
    if kind == "from":
        return key[1] + 8 > region[1][1]
    return key[1] < region[1][1]  # "below": a call's return address and frame


# The cache of CPUID answers, read RIP-relative: the one memory operand the
# "cpu-feature dispatch" rule lets a body have.
_CPUID_CACHE = re.compile(r"[\w.$]*x86_state[\w.$]*CACHED[\w.$]*(?:[+-]\d+)?\(%rip\)")
# Registers an instruction reads beyond its operands.
_IMPLICIT_READS = {"cpuid": {"a", "c"}, "xgetbv": {"c"}}
_ZERO_IDIOM = re.compile(r"(?:xor|sub)[bwlq]?|v?p?xor\w*|kxor[bwdq]")
# An 8- or 16-bit general-purpose register, a write to which leaves the rest.
_PARTIAL = re.compile(r"%(?:[abcd][lhx]|[sd]il?|[sb]pl?|r\d+[bw])")


def _x86_reads(op, operands):
    """The general-purpose register families, and `v<n>` for xmm0 to xmm7, an
    AT&T instruction reads; None if this cannot say (an instruction without
    operands that it does not know). A move reads its sources and the
    registers addressing its destination; a zeroing idiom (`xor r, r`,
    `pxor x, x`, `kxorw k, k, k` and the like) reads nothing; anything else is
    taken to read every operand, its destination included."""
    reads = set(_IMPLICIT_READS.get(op, ()))
    if not operands:
        return reads if op in _NULLARY or op in _IMPLICIT or op.startswith("ret") else None
    if _ZERO_IDIOM.fullmatch(op) and len(set(operands)) == 1:
        return reads
    if re.fullmatch(r"(?:mov|lea|set|cvt|vmov)\w*", op):
        sources = operands[:-1]
        dest = operands[-1]
        sources = sources + ([dest] if "(" in dest else [])
    elif op.startswith("j"):
        return reads
    else:
        sources = operands
    for o in sources:
        for name in re.findall(r"%(\w+)", o):
            family = _X86_FAMILIES.get(name.lower())
            if family:
                reads.add(family)
            m = re.fullmatch(r"[xyz]mm(\d+)", name)
            if m and int(m[1]) < 8:
                reads.add(f"v{m[1]}")
    return reads


def _x86_vector_dest(op, operands):
    """The vector register number an AT&T instruction writes, if its last
    operand names one; empty otherwise."""
    if operands:
        m = re.fullmatch(r"%[xyz]mm(\d+)", operands[-1])
        if m:
            return {int(m[1])}
    return set()


class X86Body:
    """One function body's control-flow graph, its natural loops, and the
    findings in it that the x86-64 rules excuse, by index into
    `instructions_of(lines)`."""

    # Callees whose input-freedom is being decided, against a cycle of calls.
    _checking = set()

    def __init__(self, lines, defined=(), public=None, shared=None, rules=True):
        self.rules = {}
        self.defined = defined
        # Shared between the bodies of one reading: `_writes_through`'s answers.
        self.shared = {} if shared is None else shared
        # Where each argument register's value comes from on entry, for the
        # registers that hold a public one: see `x86_bodies`.
        self.public = dict(public or {})
        self._frame_entry = None
        self.copies = set()
        self.ins, labels = [], {}
        for line in lines:
            text = line.strip()
            if text.startswith(".intel_syntax"):
                return
            if text.endswith(":") and not text.startswith(("#", "@", "//")):
                labels[text[:-1]] = len(self.ins)
                continue
            if not text or text.startswith((".", "#", "@", "//")):
                continue
            self.ins.append(_att(line))
        n = len(self.ins)
        self.labels = labels
        if not n:
            return
        # Basic blocks: leaders are the entry, every label, and whatever
        # follows a jump or a return.
        leaders = {0} | {i for i in labels.values() if i < n}
        for i, (op, _) in enumerate(self.ins):
            if (op.startswith("j") or op.startswith("ret") or op == "ud2") and i + 1 < n:
                leaders.add(i + 1)
        starts = sorted(leaders)
        self.block_of = {}
        self.blocks = []
        for b, s in enumerate(starts):
            e = starts[b + 1] if b + 1 < len(starts) else n
            self.blocks.append(range(s, e))
            for i in range(s, e):
                self.block_of[i] = b
        succ = []
        for b, r in enumerate(self.blocks):
            op, operands = self.ins[r[-1]]
            nxt = [self.block_of[r[-1] + 1]] if r[-1] + 1 < n else []
            target = self._target(operands)
            if op in {"jmp", "jmpq"}:
                succ.append([target] if target is not None else [])
            elif _JCC.fullmatch(op) or op in {"jrcxz", "jecxz"}:
                succ.append(([target] if target is not None else []) + nxt)
            elif op.startswith("ret") or op == "ud2":
                succ.append([])
            else:
                succ.append(nxt)
        self.succ = succ
        self.loops = self._natural_loops()
        self._input_free_cache = None
        self.copies = self._stack_copies()
        if not rules:
            return
        for i, (op, operands) in enumerate(self.ins):
            rule = self._excuse(i, op, operands)
            if (rule is None and _JCC.fullmatch(op) and self._target(operands) is not None
                    and self._input_free()):
                rule = "cpu-feature dispatch"
            if rule:
                self.rules[i] = rule

    def _input_free(self):
        """Whether the body takes no input: see the "cpu-feature dispatch"
        rule. Computed once."""
        if self._input_free_cache is None:
            self._input_free_cache = self._reads_no_input()
        return self._input_free_cache

    def _input_free_callee(self, operands):
        """The function a direct call names, where its body is in this file
        and itself takes no input; None otherwise. Such a callee reads no
        register the caller set and no memory but the CPUID cache, so the
        call reads nothing either."""
        if len(operands) != 1:
            return None
        name = operands[0].removesuffix("@PLT")
        if name not in self.defined or name in X86Body._checking:
            return None
        X86Body._checking.add(name)
        try:
            free = X86Body(self.defined[name], self.defined)._input_free()
        finally:
            X86Body._checking.discard(name)
        return name if free else None

    def _alignment_push_pop(self, i):
        """Whether instruction `i` is the stack-alignment idiom a function
        that makes a call carries: `pushq %rax` as the very first
        instruction, or a pop into a caller-saved register immediately before
        a return. Neither reads anything a caller passed: rax is no argument,
        and the pop writes a register the convention lets it write, then
        returns."""
        op, operands = self.ins[i]
        if op == "pushq":
            return i == 0 and operands == ["%rax"]
        if op == "popq" and len(operands) == 1:
            nxt = self.ins[i + 1][0] if i + 1 < len(self.ins) else ""
            return nxt.startswith("ret") and _family(operands[0]) in _X86_CALL_WRITES
        return False

    def _reads_no_input(self):
        # Every memory operand is the CPUID cache. No push or pop but the
        # stack-alignment pair, and no call but a direct one into a body in
        # the file that itself takes no input.
        calls = set()
        for i, (op, operands) in enumerate(self.ins):
            if op.startswith("call"):
                if self._input_free_callee(operands) is None:
                    return False
                calls.add(i)
                continue
            if op.startswith(("push", "pop")) and self._alignment_push_pop(i):
                continue
            if op.startswith(("call", "push", "pop", "leave", "enter")) or any(
                    o.startswith("*") for o in operands):
                return False
            for o in operands:
                if "(" in o and not _CPUID_CACHE.fullmatch(o):
                    return False
        # Forward over the control-flow graph: the argument registers that
        # may not have been written yet on some path, and no read of one.
        arguments = frozenset(_X86_ARGS | {f"v{k}" for k in range(8)})
        unwritten = {0: arguments}
        work = [0]
        while work:
            b = work.pop()
            live = set(unwritten[b])
            for i in self.blocks[b]:
                op, operands = self.ins[i]
                if i in calls:
                    # The callee reads nothing; what it writes is taken as
                    # nothing, which leaves more unwritten, not less.
                    continue
                read = _x86_reads(op, operands)
                if read is None or read & live:
                    return False
                written = _writes(op, operands)
                if written is None:
                    return False
                # An 8- or 16-bit destination keeps the rest of the register.
                if operands and _PARTIAL.fullmatch(operands[-1]):
                    written = written - {_family(operands[-1])}
                live -= written
                live -= {f"v{n}" for n in _x86_vector_dest(op, operands)}
            for t in self.succ[b]:
                merged = frozenset(live) | unwritten.get(t, frozenset())
                if t not in unwritten or merged != unwritten[t]:
                    unwritten[t] = merged
                    work.append(t)
        return True

    def _target(self, operands):
        if len(operands) == 1 and operands[0] in self.labels and self.labels[operands[0]] < len(self.ins):
            return self.block_of[self.labels[operands[0]]]
        return None

    def _natural_loops(self):
        """{header: body}, the union of the natural loops of every back edge
        into that header."""
        reach, stack = {0}, [0]
        while stack:
            for s in self.succ[stack.pop()]:
                if s not in reach:
                    reach.add(s)
                    stack.append(s)
        preds = {b: [p for p in reach if b in self.succ[p]] for b in reach}
        dom = {b: set(reach) for b in reach}
        dom[0] = {0}
        changed = True
        while changed:
            changed = False
            for b in sorted(reach - {0}):
                new = set(reach)
                for p in preds[b]:
                    new &= dom[p]
                new = (new if preds[b] else set()) | {b}
                if new != dom[b]:
                    dom[b], changed = new, True
        loops = {}
        for u in reach:
            for h in self.succ[u]:
                if h in dom[u]:
                    # Everything that reaches u without passing through h.
                    body, stack = {h, u}, ([u] if u != h else [])
                    while stack:
                        for p in preds[stack.pop()]:
                            if p not in body:
                                body.add(p)
                                stack.append(p)
                    loops.setdefault(h, set()).update(body)
        self.dom = dom
        return loops

    def _counter(self, body, family, header, at=None):
        """Whether `family` is a counter of the loop `body`, whose header is
        `header`: written there only by constant steps, stepped at least once,
        and public on every edge into the loop (`_public_on_entry`). None of
        the loop may be a call, other than one `_loop_writes` allows, or
        otherwise write registers this cannot see. With `at`, the index of the
        instruction whose flags the branch reads, a counter the compiler
        spills and reloads also counts (`_spilled_counter`)."""
        stepped = False
        for b in body:
            for i in self.blocks[b]:
                op, operands = self.ins[i]
                written = self._loop_writes(op, operands, i)
                if written is None:
                    return False
                if family in written:
                    if _step(op, operands) != family:
                        return at is not None and self._spilled_counter(body, family, header, at)
                    stepped = True
        return stepped and self._public_on_entry(header, body, family=family)

    def _spilled_counter(self, body, family, header, at):
        """Whether `family` is a counter of the loop `body`, whose header is
        `header`, that the compiler keeps in a stack slot across the calls in
        it, using the register for other values in between: see "spilled
        counters" under the counter-loop rule. `at` is the instruction whose
        flags the branch reads, where the register must hold the counter."""
        slots, stepped = set(), False
        for b in body:
            for i in self.blocks[b]:
                op, operands = self.ins[i]
                written = self._loop_writes(op, operands, i)
                if written is None or "sp" in written:
                    return False
                stepped |= family in written and _step(op, operands) == family
                if op == "movq" and len(operands) == 2 and operands[0] == _QWORD.get(family):
                    m = _RSP_SLOT.fullmatch(operands[1])
                    if m:
                        slots.add(int(m[1] or 0))
        return stepped and any(self._holds_counter(body, family, header, at, slot)
                               for slot in sorted(slots))

    def _holds_counter(self, body, family, header, at, slot):
        """The dataflow of `_spilled_counter` for one slot, from either of two
        starting points: on entry to the header the register holds the
        counter and the slot is unknown, or the slot holds it and no register
        does. Either way what holds it on entry must hold a public value there
        (`_public_on_entry`), and the slot's address must not escape the
        function (`_frame`)."""
        self._frame()
        sp = self._frame_entry[header].sp
        if sp is None or self._escaped((sp[0], sp[1] + slot)):
            return False
        return any(self._holds_counter_from(body, family, header, at, slot, start)
                   and self._public_on_entry(header, body, **({"slot": slot} if start[1]
                                                               else {"family": family}))
                   for start in ((frozenset({family}), False), (frozenset(), True)))

    def _holds_counter_from(self, body, family, header, at, slot, start):
        """Forward over the loop, must, (the registers that hold the counter,
        whether the slot does), from `start` at the header. A constant step
        keeps what a register holds; a reload from the slot gives it what the
        slot holds; any other write loses it. A store of a whole register
        into the slot gives the slot what that register holds; any other
        store that may reach those bytes loses it: by the stack pointer and an
        offset, or as `_frame` places it (indexed, through a copy of the stack
        pointer, a call below the stack pointer). `family` must hold the
        counter at `at`, and every edge back to the header must hold at least
        what `start` assumed there."""
        sp = self._frame_entry[header].sp
        key = (sp[0], sp[1] + slot)
        regs0, held0 = start
        state = {header: start}
        work = [header]
        while work:
            b = work.pop()
            regs, held = state[b]
            for i in self.blocks[b]:
                op, operands = self.ins[i]
                if i == at and family not in regs:
                    return False
                if _writes_slot(op, operands, slot) or any(
                        _hits(r, key) for r in self._frame_regions.get(i, ())):
                    src = _family(operands[0]) if op == "movq" and len(operands) == 2 else None
                    exact = src is not None and _rsp_offset(operands[1], op, operands)[0] == slot
                    held = exact and operands[0] == _QWORD.get(src) and src in regs
                written = self._loop_writes(op, operands, i)
                if written:
                    kept = set(regs)
                    for fam in written:
                        if _spill_reload(op, operands, fam) == slot:
                            if held:
                                kept.add(fam)
                            else:
                                kept.discard(fam)
                        elif _step(op, operands) != fam:
                            kept.discard(fam)
                    regs = frozenset(kept)
            for t in self.succ[b]:
                if t not in body:
                    continue
                if t == header:
                    if not regs0 <= regs or (held0 and not held):
                        return False
                    continue
                new = (regs, held) if t not in state else (state[t][0] & regs,
                                                          state[t][1] and held)
                if state.get(t) != new:
                    state[t] = new
                    work.append(t)
        return True

    def _renamed_counter(self, body, family, header, at):
        """Whether `family` at `at` is a loop counter carried across whole
        64-bit register copies (`movq %rA, %rB`) and an optional non-escaping
        spill slot: on entry to `header`, one register `r0` holds a public
        value (`_public_on_entry`); inside the loop every write preserves the
        counter only through whole 64-bit register copies, spills/reloads of
        that slot, or constant steps; `family` holds the counter at `at`; and
        every edge back to `header` returns a stepped counter in `r0`.

        Returned under its own rule name (`"renamed counter loop"`) so that
        `"counter loop"` is unchanged for every existing probe; only probes
        explicitly listing it in `X86_EXCUSE_CEILINGS` accept it.
        """
        slots = set()
        for b in body:
            for i in self.blocks[b]:
                op, operands = self.ins[i]
                written = self._loop_writes(op, operands, i)
                if written is None or "sp" in written:
                    return False
                if op == "movq" and len(operands) == 2:
                    src = _family(operands[0])
                    if src and operands[0] == _QWORD.get(src):
                        m = _RSP_SLOT.fullmatch(operands[1])
                        if m:
                            slots.add(int(m[1] or 0))
        self._frame()
        sp = self._frame_entry[header].sp
        starts = [r0 for r0 in sorted(set(_GPRS) - {"sp"})
                  if self._public_on_entry(header, body, family=r0)]
        if not starts:
            return False
        candidates = [None]
        if sp is not None:
            candidates += [s for s in sorted(slots) if not self._escaped((sp[0], sp[1] + s))]
        return any(self._renamed_counter_from(body, family, header, at, r0, slot)
                   for r0 in starts for slot in candidates)

    def _renamed_counter_from(self, body, family, header, at, r0, slot):
        """Forward must-dataflow of `_renamed_counter` for starting register
        `r0` and optional spill `slot`, tracking `(regs, held, stepped_regs,
        stepped_held)`. Every path back to `header` must hold a stepped
        counter in `r0`, and `family` must hold the counter at `at`."""
        key = None
        if slot is not None:
            sp = self._frame_entry[header].sp
            key = (sp[0], sp[1] + slot)
        state = {header: (frozenset({r0}), False, frozenset(), False)}
        work = [header]
        while work:
            b = work.pop()
            regs, held, sregs, sheld = state[b]
            for i in self.blocks[b]:
                op, operands = self.ins[i]
                if i == at and family not in regs:
                    return False
                if slot is not None and (_writes_slot(op, operands, slot) or any(
                        _hits(r, key) for r in self._frame_regions.get(i, ()))):
                    src = _family(operands[0]) if op == "movq" and len(operands) == 2 else None
                    exact = (src is not None and operands[0] == _QWORD.get(src)
                             and _rsp_offset(operands[1], op, operands)[0] == slot)
                    held = exact and src in regs
                    sheld = exact and src in sregs
                written = self._loop_writes(op, operands, i)
                if written:
                    kept, kept_s = set(regs), set(sregs)
                    for fam in written:
                        if slot is not None and _spill_reload(op, operands, fam) == slot:
                            if held:
                                kept.add(fam)
                            else:
                                kept.discard(fam)
                            if sheld:
                                kept_s.add(fam)
                            else:
                                kept_s.discard(fam)
                        elif (op == "movq" and len(operands) == 2
                              and operands[1] == _QWORD.get(fam)):
                            src = _family(operands[0])
                            if src and operands[0] == _QWORD.get(src) and src in regs:
                                kept.add(fam)
                            else:
                                kept.discard(fam)
                            if src and operands[0] == _QWORD.get(src) and src in sregs:
                                kept_s.add(fam)
                            else:
                                kept_s.discard(fam)
                        elif _step(op, operands) == fam and fam in regs:
                            kept.add(fam)
                            kept_s.add(fam)
                        else:
                            kept.discard(fam)
                            kept_s.discard(fam)
                    regs, sregs = frozenset(kept), frozenset(kept_s)
            for t in self.succ[b]:
                if t not in body:
                    continue
                if t == header:
                    if r0 not in regs or r0 not in sregs:
                        return False
                    continue
                new = ((regs, held, sregs, sheld) if t not in state
                       else (state[t][0] & regs, state[t][1] and held,
                             state[t][2] & sregs, state[t][3] and sheld))
                if state.get(t) != new:
                    state[t] = new
                    work.append(t)
        return self.block_of[at] in state

    def _public_on_entry(self, header, body, family=None, slot=None):
        """Whether, on every edge into the loop `body` at `header` from
        outside it (and on entry to the function, where the header is its
        first block), `family` holds a public value, "const" or "arg" in
        `_frame`, or the slot at `slot(%rsp)` does, its address not escaping."""
        self._frame()
        entries = [self._frame_exit[p] for p in self._frame_exit
                   if header in self.succ[p] and p not in body]
        if header == 0:
            entries.append(self._frame_initial())
        if not entries:
            return False
        for st in entries:
            if family is not None and not st.org.get(family, _OTHER) <= _PUBLIC:
                return False
            if slot is not None:
                if st.sp is None:
                    return False
                k = (st.sp[0], st.sp[1] + slot)
                value = st.slots.get(k)
                if value is None or not value[0] <= _PUBLIC or self._escaped(k):
                    return False
        return True

    def call_arguments(self):
        """{callee: {argument: origins}} over every direct call and tail
        jump in the body to a function in the file, the origins united over
        the calls: each argument register by family, and each stack argument
        passed public by name (`_stack_arguments`)."""
        if not getattr(self, "blocks", None):
            return {}
        self._frame()
        return self._frame_calls

    def _frame_initial(self):
        org = {f: _OTHER for f in _GPRS}
        org["sp"] = _CONST
        slots = {}
        for f, origins in self.public.items():
            off = _stack_argument(f)
            if off is None:
                org[f] = origins
            else:
                slots[(0, off)] = (origins, None)
        alias = {f: (("arg", f), 0, True) for f in _X86_ARGS}
        return _Frame(org, {}, _OTHER, (0, 0), slots, alias)

    def _stack_arguments(self, st, i):
        """{stack argument name: origins} for the public values the call or
        tail jump at `i` passes on the stack, from the state `st` before it:
        the slots at and above the stack pointer, where a callee finds its
        stack arguments from `8(%rsp)` up (a call pushes its return address
        below them; a tail jump leaves the caller's own there), their
        addresses not escaping, and not passed in an argument register,
        at or below them: the callee could write the slot through that,
        which it does not see as its own frame. A stack argument not listed
        is not public."""
        if st.sp is None:
            return {}
        epoch, at = st.sp
        above = 8 if self.ins[i][0].startswith("call") else 0
        passed = [st.alias[f] for f in _X86_ARGS if f in st.alias]
        if "?" in passed:
            return {}
        out = {}
        for (e, off), (origins, _) in st.slots.items():
            s = off - at + above
            if (e == epoch and s >= 8 and s % 8 == 0 and origins <= _PUBLIC
                    and not self._escaped((e, off))
                    and not any(not _argument_epoch(a[0]) and (a[0] != e or a[1] is None
                                                               or a[1] < off + 8)
                                for a in passed)):
                out[f"{s}(%rsp)"] = origins
        return out

    def _frame(self):
        """The forward dataflow described under "Where a counter starts",
        computed once. A first pass finds the addresses that escape, and the
        stores in counted loops it can bound (`_loop_spans`); where either
        finds any, a second pass, which does not follow values through the
        slots an escape reaches and places those stores as bounded, replaces
        the first. Neither changes the addresses registers hold, which the
        bounds are made from. Sets
        `_frame_entry` and `_frame_exit` (the state at each block's start and
        end), `_frame_regions` (the bytes each store may reach), `_escapes`
        and `_frame_calls` (see `call_arguments`)."""
        if self._frame_entry is not None:
            return
        self._static, self._spans = {}, {}
        self._escapes = frozenset()
        escapes = set()
        states = self._frame_flow(escapes)
        spans = self._loop_spans(states)
        own = any(e == "?" or not _argument_epoch(e[0]) for e in escapes)
        if spans or own:
            self._spans = spans
            if own:
                self._escapes = frozenset(escapes)
            escapes = set()
            states = self._frame_flow(escapes)
        self._escapes = frozenset(escapes)
        self._frame_regions, self._frame_exit, self._frame_calls = {}, {}, {}
        for b, entry in states.items():
            st = entry.copy()
            for i in self.blocks[b]:
                name = self._frame_info(i)["name"]
                if name in self.defined and self.ins[i][0].startswith(("call", "jmp")):
                    org = {f: st.org.get(f, _OTHER) for f in _X86_ARGS}
                    org.update(self._stack_arguments(st, i))
                    prev = self._frame_calls.get(name)
                    self._frame_calls[name] = (org if prev is None else _unite_arguments(prev, org))
                self._frame_regions[i] = self._frame_step(st, i, set())
            self._frame_exit[b] = st
        self._frame_entry = states

    def _frame_flow(self, escapes):
        states = {0: self._frame_initial()}
        work = [0]
        while work:
            b = work.pop()
            st = states[b].copy()
            for i in self.blocks[b]:
                self._frame_step(st, i, escapes)
            for t in self.succ[b]:
                new = st.copy() if t not in states else states[t].join(st)
                if t not in states or new != states[t]:
                    states[t] = new
                    work.append(t)
        return states

    def _loop_spans(self, states):
        """{store instruction: ("at", (epoch, offset), size)} for the stores
        through a pointer stepped in a counted loop, which the flow alone
        places from the pointer's start up: here placed between its start and
        its value after the last iteration. The loop has one edge back, a
        `jne` to the header whose flags come from `cmp $B` of a counter, or
        from the counter's own step (B is zero). Counter and pointer are each
        written in the loop only by one constant step, which runs exactly once
        each time round: its block dominates the edge back and lies on no
        cycle that avoids the header, and the counter's comes before the
        compare. The counter starts from one immediate, the same on every
        edge in, written in the block that edge leaves; the pointer from one
        exact address. The loop then runs (B - start) / step times, a whole
        positive number, or this bounds nothing: the counter would wrap."""
        spans = {}
        exits = {}
        for h, body in self.loops.items():
            latches = [u for u in body if h in self.succ[u]]
            outside = [p for p in states if h in self.succ[p] and p not in body]
            if len(latches) != 1 or not outside:
                continue
            u = latches[0]
            writes, ok = {}, True
            for b in body:
                for i in self.blocks[b]:
                    w = self._loop_writes(*self.ins[i], i)
                    if w is None:
                        ok = False
                        break
                    for f in w:
                        writes.setdefault(f, []).append(i)
                if not ok:
                    break
            if not ok:
                continue

            def stepped(f):
                """(instruction, step) of `f`'s one write in the loop, where
                it is a constant step run once each time round; else None."""
                ws = writes.get(f, [])
                if len(ws) != 1:
                    return None
                i = ws[0]
                op, operands = self.ins[i]
                if _step(op, operands) != f or op.startswith("lea"):
                    return None
                b = self.block_of[i]
                if b not in self.dom.get(u, ()) or not self._once(body, h, b):
                    return None
                return i, self._frame_info(i)["delta"]

            # The counter and its bound.
            last = self.blocks[u][-1]
            op, operands = self.ins[last]
            if op != "jne" or self._target(operands) != h:
                continue
            at = next((j for j in range(last - 1, self.blocks[u][0] - 1, -1)
                       if not _NO_FLAGS.fullmatch(self.ins[j][0])), None)
            if at is None:
                continue
            sop, sargs = self.ins[at]
            if (re.fullmatch(r"cmp[lq]", sop) and len(sargs) == 2 and _IMM.fullmatch(sargs[0])
                    and _family(sargs[1])):
                c, bound = _family(sargs[1]), _immediate(sargs[0])
                wide = sop == "cmpq"
            elif _step(sop, sargs) and not sop.startswith("lea"):
                c, bound, wide = _step(sop, sargs), 0, _QWORD.get(_step(sop, sargs)) in sargs
            else:
                continue
            step = stepped(c)
            if step is None or (self.block_of[step[0]] == u and step[0] > at):
                continue
            starts = {self._immediate_start(p, c) for p in outside}
            if len(starts) != 1 or None in starts:
                continue
            start, delta = starts.pop(), step[1]
            # Where the compare or the step is 32 bits wide, both ends small
            # enough that neither width wraps between them.
            wide = wide and _QWORD.get(c) in self.ins[step[0]][1]
            if not wide and not (0 <= start < 2**31 and 0 <= bound < 2**31):
                continue
            if delta == 0 or (bound - start) % delta or (bound - start) // delta <= 0:
                continue
            trips = (bound - start) // delta

            # The pointers stepped with it.
            for b in body:
                for i in self.blocks[b]:
                    for mem, size in self._frame_info(i).get("stores", ()):
                        if mem is None or mem[2] is not None or mem[0] is None:
                            continue
                        disp, base = mem[0], mem[1]
                        if base in (None, "sp"):
                            continue
                        moved = stepped(base)
                        if moved is None:
                            continue
                        found = set()
                        for p in outside:
                            if p not in exits:
                                st = states[p].copy()
                                for j in self.blocks[p]:
                                    self._frame_step(st, j, set())
                                exits[p] = st
                            found.add(exits[p].alias.get(base))
                        a = found.pop() if len(found) == 1 else None
                        if a is None or a == "?" or a[1] is None or not a[2]:
                            continue
                        reach = trips * moved[1]
                        lo = a[1] + disp + min(0, reach)
                        spans[i] = ("at", (a[0], lo), abs(reach) + size)
        return spans

    def _once(self, body, header, b):
        """Whether block `b` of the loop `body` lies on no cycle within it
        that avoids `header`: it runs at most once each time round."""
        if b == header:
            return True
        seen, stack = set(), [s for s in self.succ[b] if s in body and s != header]
        while stack:
            x = stack.pop()
            if x == b:
                return False
            if x not in seen:
                seen.add(x)
                stack.extend(s for s in self.succ[x] if s in body and s != header)
        return True

    def _immediate_start(self, p, f):
        """The value the last write to `f` in block `p` gives it, where that
        is `xor` of it with itself or a move of an immediate; else None."""
        for j in range(self.blocks[p][-1], self.blocks[p][0] - 1, -1):
            op, operands = self.ins[j]
            w = self._loop_writes(op, operands, j)
            if w is None:
                return None
            if f in w:
                if _ZERO_IDIOM.fullmatch(op) and len(set(operands)) == 1:
                    return 0
                if (re.fullmatch(r"mov(?:abs)?[lq]", op) and len(operands) == 2
                        and _IMM.fullmatch(operands[0])):
                    n = _immediate(operands[0])
                    return n & 0xFFFFFFFF if op == "movl" else n
                return None
        return None

    def _escaped(self, key):
        """Whether the slot `key` may be reached through an address that
        escaped: one in the frame at or below its last byte, or in another
        epoch of it, or one not placed. A stack argument, at or above
        `8(%rsp)` on entry, is not reached through an address placed below the
        return address: that points into an object of this function's own
        frame, which ends below the return address, and compiled code does not
        derive a pointer past the object it points into."""
        for e in self._escapes:
            if e == "?":
                return True
            if _argument_epoch(e[0]):
                continue
            if e[0] != key[0] or e[1] is None or e[1] < key[1] + 8:
                if e[0] == key[0] == 0 and e[1] is not None and e[1] < 0 <= key[1] - 8:
                    continue
                return True
        return False

    def _writes_through(self, name, f):
        """What the function `name`, in the file, may store into through the
        address its argument register `f` holds on entry, as regions relative
        to that address: ("at", offset, size) or ("from", offset), the offset
        None for anywhere. An empty list where it only reads through it. None
        where the address, or one made from it, may outlive the call -- stored
        to memory, passed to a call that may keep it -- or a store of its
        cannot be placed."""
        key = ("writes through", name, f)
        if key not in self.shared:
            self.shared[key] = None  # until shown, and against a cycle of calls
            body = X86Body(self.defined[name], self.defined, shared=self.shared, rules=False)
            found = None
            if getattr(body, "blocks", None):
                body._frame()
                epoch = ("arg", f)
                found = []
                for regions in body._frame_regions.values():
                    for r in regions:
                        if r[0] == "any":
                            found = None
                            break
                        if r[1][0] == epoch:
                            found.append((r[0], r[1][1], r[2] if r[0] == "at" else None))
                    if found is None:
                        break
                if any(e == "?" or e[0] == epoch for e in body._escapes):
                    found = None
            self.shared[key] = None if found is None else sorted(set(found), key=repr)
        return self.shared[key]

    def _copy_length(self, i):
        """The constant length a "stack copy" call at `i` was given in rdx,
        from the last write to it in the call's block; None if not one."""
        for j in range(i - 1, self.blocks[self.block_of[i]][0] - 1, -1):
            op, operands = self.ins[j]
            written = _writes(op, operands)
            if written is None or "d" in written:
                if (written is not None and re.fullmatch(r"mov[lq]", op)
                        and _IMM.fullmatch(operands[0]) and operands[1] in {"%edx", "%rdx"}):
                    return _immediate(operands[0])
                return None
        return None

    def _region(self, st, mem, size):
        """The bytes a store to memory `mem` (as `_memory` gives it) of `size`
        bytes may reach, in this frame or in what an argument points to:
        ("at", (epoch, offset), size), ("from", (epoch, offset)) for every
        byte from `offset` up (anywhere in the epoch where the offset is
        None), or ("any",); None for memory neither can be."""
        if mem is None:
            return ("any",)
        disp, base, index, scale = mem
        if base == "sp" or base in st.alias:
            start = self._address(st, base)
            if start == "?":
                return ("any",)
            epoch, offset, exact = start
            if offset is None or disp is None:
                return ("from", (epoch, None))
            at = offset + disp
            if index is None:
                return ("at", (epoch, at), size) if exact else ("from", (epoch, at))
            if index == "sp" or index in st.alias or st.lo.get(index) is None:
                return ("from", (epoch, None))
            return ("from", (epoch, at + scale * st.lo[index]))
        if index == "sp" or index in st.alias:
            start = self._address(st, index)
            return ("any",) if start == "?" else ("from", (start[0], None))
        return None

    @staticmethod
    def _address(st, f):
        """The address `f` may hold, as in `_Frame.alias`; the stack pointer's
        own, exact, or "?" where it is not followed."""
        if f == "sp":
            return (*st.sp, True) if st.sp is not None else "?"
        return st.alias[f]

    def _frame_info(self, i):
        """What `_frame_step` needs of instruction `i` that does not depend
        on the state, computed once."""
        info = self._static.get(i)
        if info is not None:
            return info
        op, operands = self.ins[i]
        name = operands[0].removesuffix("@PLT") if len(operands) == 1 else ""
        info = {"name": name, "call": op.startswith("call")}
        if info["call"]:
            info["written"] = self._loop_writes(op, operands, i)
            self._static[i] = info
            return info
        written = _writes(op, operands)
        info["written"] = written
        if written is None:
            self._static[i] = info
            return info
        mov = re.fullmatch(r"(?:mov|lea|set|cvt|vmov)\w*", op) is not None
        lea = re.fullmatch(r"lea[wlq]?", op) is not None
        sources = operands[:-1] if mov else operands
        reads = _x86_reads(op, operands)
        if reads is not None:
            reads = {f for f in reads if not f.startswith("v")}
            # `_x86_reads` takes every operand of an instruction other than a
            # move to be read; these write their last one (two for `mulx`)
            # without reading it.
            pure = (operands[-2:] if re.fullmatch(r"mulx[lq]?", op)
                    else operands[-1:] if len(operands) == 3 and not re.fullmatch(r"sh[lr]d\w*", op)
                    else [])
            for x in pure:
                if _family(x) and x not in operands[:len(operands) - len(pure)]:
                    reads.discard(_family(x))
            if _MUL_READS.fullmatch(op) and len(operands) == 1 or op in _SIGN_EXTEND:
                reads.add("a")
            elif re.fullmatch(r"mulx[lq]?", op):
                reads.add("d")
            elif re.fullmatch(r"cmpxchg\w*", op):
                reads.add("a")
            elif op in _IMPLICIT:
                reads = None
        loads = (not lea and any("(" in x for x in sources)) or op.startswith("pop")
        vector = any(_VECTOR_OPERAND.search(x) for x in sources)
        # Registers read whole, as values rather than to address memory.
        direct = {_family(x) for x in sources if "(" not in x and _family(x)}
        if reads is not None:
            direct &= reads | {"sp"}
        stores = _stored(op, operands)
        dest = operands[-1] if operands else ""
        info.update(
            mov=mov, lea=lea, reads=reads, opaque=reads is None or loads or vector,
            direct=direct, flag_reads=_FLAG_READS.fullmatch(op) is not None,
            stores=[(_memory(x), _store_size(op, operands)) for x in stores],
            # Registers whose value a store puts in memory.
            stored_values=[_family(x) for x in operands if "(" not in x and _family(x)]
            if stores else [],
            push=re.fullmatch(r"push[wq]?", op) is not None,
            pop=re.fullmatch(r"pop[wq]?", op) is not None,
            pushed=(_family(operands[0]) if op.startswith("push") and operands
                    and "(" not in operands[0] else None),
            dest=dest, partial=_PARTIAL.fullmatch(dest) is not None,
            dword=_DWORD.fullmatch(dest) is not None,
            zero=_ZERO_IDIOM.fullmatch(op) is not None and len(set(operands)) == 1,
            imm=(_immediate(operands[0]) if re.fullmatch(r"mov(?:abs)?[lq]", op)
                 and len(operands) == 2 and _IMM.fullmatch(operands[0]) else None),
            step=_step(op, operands),
            copy=(_family(operands[0]) if op in {"movq", "movl"} and len(operands) == 2
                  and "(" not in operands[0] else None),
            reload=(int(_RSP_SLOT.fullmatch(operands[0])[1] or 0) if op == "movq"
                    and len(operands) == 2 and _RSP_SLOT.fullmatch(operands[0]) else None),
            spill=(int(_RSP_SLOT.fullmatch(stores[0])[1] or 0)
                   if op == "movq" and len(stores) == 1 and _RSP_SLOT.fullmatch(stores[0])
                   else None),
            lea_mem=_memory(operands[0]) if lea and len(operands) == 2 else None,
            flags=("keep" if _NO_FLAGS.fullmatch(op) or re.fullmatch(r"not[bwlq]?", op)
                   or op.startswith(("j", "ret"))
                   else "set" if _FLAGS_FROM_OPERANDS.fullmatch(op)
                   and not re.fullmatch(r"(?:adc|sbb)\w*", op) else "add"),
        )
        if info["step"] is not None:
            info["delta"] = (1 if op.startswith("inc") else -1 if op.startswith("dec")
                             else _immediate(operands[0]) if op.startswith("add")
                             else -_immediate(operands[0]) if op.startswith("sub")
                             else _memory(operands[0])[0])
        if "sp" in written:
            imm = len(operands) == 2 and _IMM.fullmatch(operands[0]) and operands[1] == "%rsp"
            if info["push"] or info["pop"]:
                info["sp"] = ("by", -8 if info["push"] else 8)
            elif imm and op in {"subq", "addq"}:
                info["sp"] = ("by", _immediate(operands[0]) * (1 if op == "addq" else -1))
            elif imm and op == "andq":
                # Aligned down by an amount not known here: a new epoch.
                info["sp"] = ("epoch",)
            elif op.startswith("leave"):
                info["sp"] = ("from", "bp", 8)
            elif op == "movq" and len(operands) == 2 and _family(operands[0]):
                info["sp"] = ("from", _family(operands[0]), 0)
            elif (lea and info["lea_mem"] and info["lea_mem"][0] is not None
                  and info["lea_mem"][2] is None and info["lea_mem"][1]):
                info["sp"] = ("from", info["lea_mem"][1], info["lea_mem"][0])
            else:
                info["sp"] = ("unknown",)
        self._static[i] = info
        return info

    def _frame_step(self, st, i, escapes):
        """`st` after instruction `i`, in place; returns the regions the
        instruction may store into (`_region`, and ("below", key) for a call:
        its return address and its frame). Adds to `escapes` every address
        the instruction lets outlive it."""
        info = self._frame_info(i)

        def escape(f):
            if f == "sp" or f in st.alias:
                a = self._address(st, f)
                escapes.add(a if a == "?" else a[:2])

        def forget(families):
            for f in families:
                st.org[f] = _OTHER
                st.lo.pop(f, None)
                st.alias.pop(f, None)

        def kill(regions):
            if st.slots and regions:
                for k in [k for k in st.slots if any(_hits(r, k) for r in regions)]:
                    del st.slots[k]

        def through(callee, f):
            """Regions a call or tail call to `callee` stores into through
            what `f` holds; escapes it where that cannot be bounded."""
            if f not in st.alias:
                return []
            writes = (self._writes_through(callee, f)
                      if callee in self.defined and callee.startswith(_RUST_MANGLED) else None)
            if writes is None:
                escape(f)
                return []
            a = st.alias[f]
            out = []
            for kind, off, size in writes:
                if a == "?":
                    out.append(("any",))
                elif a[1] is None or off is None:
                    out.append(("from", (a[0], None)))
                elif kind == "at" and a[2]:
                    out.append(("at", (a[0], a[1] + off), size))
                else:
                    out.append(("from", (a[0], a[1] + off)))
            return out

        written = info["written"]
        name = info["name"]
        if info["call"]:
            regions = [("below", st.sp)] if st.sp is not None else [("any",)]
            if i in self.copies:
                # `memcpy` or `memset`: it writes its length from rdi, and
                # only reads what rsi points to.
                dest, n = st.alias.get("di"), self._copy_length(i)
                if dest is not None:
                    regions.append(("any",) if dest == "?" or n is None
                                   else ("from", (dest[0], None)) if dest[1] is None
                                   else ("at", dest[:2], n) if dest[2]
                                   else ("from", dest[:2]))
            elif written is not None:
                for f in _X86_ARGS:
                    regions += through(name, f)
            if written is None:
                for f in list(st.alias):
                    escape(f)
                st.slots.clear()
                written = set(_GPRS)
            forget(written)
            st.flags = _OTHER
            kill(regions)
            return regions
        if written is None:
            for f in list(st.alias):
                escape(f)
            forget(_GPRS)
            st.slots.clear()
            st.flags = _OTHER
            return [("any",)]
        regions = []
        if name in self.defined and self.ins[i][0].startswith("jmp"):
            # A tail call: what it is passed may be written or kept.
            for f in _X86_ARGS:
                regions += through(name, f)

        if info["opaque"]:
            value = _OTHER
        else:
            value = frozenset().union(*(st.org.get(f, _OTHER) for f in info["reads"])) or _CONST
            if info["flag_reads"]:
                value |= st.flags

        # Stores, and addresses stored.
        for f in info["stored_values"]:
            escape(f)
        for mem, size in info["stores"]:
            r = self._spans.get(i) or self._region(st, mem, size)
            if r is not None:
                regions.append(r)
        if info["push"]:
            if info["pushed"] is not None:
                escape(info["pushed"])
            regions.append(("at", (st.sp[0], st.sp[1] - 8), 8) if st.sp is not None
                           else ("any",))
        kill(regions)
        if info["spill"] is not None and st.sp is not None:
            k = (st.sp[0], st.sp[1] + info["spill"])
            src = self.ins[i][1][0]
            if _IMM.fullmatch(src):
                st.slots[k] = (_CONST, _immediate(src))
            elif _family(src) and src == _QWORD[_family(src)]:
                st.slots[k] = (st.org.get(_family(src), _OTHER), st.lo.get(_family(src)))

        # The stack pointer.
        if "sp" in written:
            how = info["sp"]
            if how[0] == "by":
                st.sp = None if st.sp is None else (st.sp[0], st.sp[1] + how[1])
            elif how[0] == "epoch":
                st.sp = (("and", i), 0)
            elif how[0] == "from":
                start = st.alias.get(how[1])
                st.sp = (None if start in (None, "?") or not start[2] or start[1] is None
                         or _argument_epoch(start[0]) else (start[0], start[1] + how[2]))
            else:
                st.sp = None

        # The registers written.
        for f in written - {"sp"}:
            org, lo, alias = value, None, None
            mine = _family(info["dest"]) == f
            if info["partial"] and mine:
                org = value | st.org.get(f, _OTHER)
            elif info["zero"]:
                org, lo = _CONST, 0
            elif info["imm"] is not None:
                n = info["imm"]
                org, lo = _CONST, (n & 0xFFFFFFFF if self.ins[i][0] == "movl" else n)
            elif info["step"] == f:
                org = st.org.get(f, _OTHER)
                if st.lo.get(f) is not None:
                    lo = st.lo[f] + info["delta"]
                a = st.alias.get(f)
                if a is not None:
                    alias = ("?" if a == "?" else (a[0], None, False) if a[1] is None
                             else (a[0], a[1] + info["delta"], a[2]))
            elif info["copy"] is not None:
                src = info["copy"]
                quad = self.ins[i][0] == "movq"
                org = _CONST if src == "sp" else st.org.get(src, _OTHER)
                lo = st.lo.get(src) if quad else None
                if src == "sp" or src in st.alias:
                    a = self._address(st, src)
                    alias = a if quad or a == "?" else (a[0], None, False)
            elif info["reload"] is not None:
                k = None if st.sp is None else (st.sp[0], st.sp[1] + info["reload"])
                if k in st.slots and not self._escaped(k):
                    org, lo = st.slots[k]
            elif info["lea"]:
                mem = info["lea_mem"]
                if mem is None:
                    org = _OTHER
                else:
                    disp, base, index, scale = mem
                    if base == "sp" or base in st.alias:
                        a = self._address(st, base)
                        alias = ("?" if a == "?"
                                 else (a[0], a[1] + disp, a[2])
                                 if a[1] is not None and disp is not None and index is None
                                 else (a[0], None, False))
                    elif index == "sp" or index in st.alias:
                        a = self._address(st, index)
                        alias = "?" if a == "?" else (a[0], None, False)
                    elif (disp is not None and index is None and base is not None
                          and st.lo.get(base) is not None):
                        lo = st.lo[base] + disp
            elif not info["pop"] and any(r == "sp" or r in st.alias for r in info["direct"]):
                # Arithmetic on an address: somewhere in the same memory.
                found = {self._address(st, r) for r in info["direct"]
                         if r == "sp" or r in st.alias}
                epochs = {a if a == "?" else a[0] for a in found}
                alias = ((epochs.pop(), None, False) if len(epochs) == 1 and "?" not in epochs
                         else "?")
            # A 32-bit write clears the upper half: at least zero, and no
            # more is taken from 32-bit arithmetic, which wraps.
            if info["dword"] and mine and info["imm"] is None:
                lo = 0
            st.org[f] = org
            if lo is None:
                st.lo.pop(f, None)
            else:
                st.lo[f] = lo
            if alias is None:
                st.alias.pop(f, None)
            else:
                st.alias[f] = alias

        # The flags.
        if info["flags"] != "keep":
            flags = (_OTHER if info["opaque"] else
                     frozenset().union(*(st.org.get(f, _OTHER) for f in info["reads"])) or _CONST)
            st.flags = flags if info["flags"] == "set" else st.flags | flags
        return regions

    def _invariant(self, body, family):
        for b in body:
            for i in self.blocks[b]:
                written = self._loop_writes(*self.ins[i], i)
                if written is None or family in written:
                    return False
        return True

    def _loop_writes(self, op, operands, i=None):
        """What an instruction in a loop may write, for the counter rule: as
        `_writes`, except that a direct call to a function in the same file,
        and a call the "stack copy" rule reads as `memcpy` or `memset`, write
        the caller-saved registers."""
        name = operands[0].removesuffix("@PLT") if len(operands) == 1 else ""
        if op in {"call", "callq"} and name in self.defined and name.startswith(_RUST_MANGLED):
            return _X86_CALL_WRITES
        if i is not None and i in self.copies:
            return _X86_CALL_WRITES
        return _writes(op, operands)

    def _excuse(self, i, op, operands):
        if op in {"jmp", "jmpq"}:
            return "unconditional jump" if self._target(operands) is not None else None
        if op.startswith("call") and operands and operands[0].lstrip("*").split("@")[0] == "memset":
            if self._constant_memset(i):
                return "constant memset"
        if op.startswith("call"):
            return "stack copy" if i in self.copies else None
        if op in {"je", "jne"} and self._round_dispatch(i):
            return "round-count dispatch"
        if op in {"je", "jne"} and self._loop_guard(i):
            return "loop-count guard"
        if not (_JCC.fullmatch(op) or op in {"jrcxz", "jecxz"}):
            return None
        b = self.block_of[i]
        target = self._target(operands)
        if target is None or i != self.blocks[b][-1]:
            return None
        # The counters the branch's condition reads, and the registers that
        # must stay fixed in the loop.
        if op in {"jrcxz", "jecxz"}:
            counters, fixed, at = ["c"], [], i
        else:
            source = None
            for j in range(i - 1, self.blocks[b][0] - 1, -1):
                prev_op, prev = self.ins[j]
                if not _NO_FLAGS.fullmatch(prev_op):
                    source, at = (prev_op, prev), j
                    break
            if source is None:
                return None
            sop, sargs = source
            regs = [_family(a) for a in sargs]
            if _step(sop, sargs) and not sop.startswith("lea"):
                counters, fixed = [_step(sop, sargs)], []
            elif re.fullmatch(r"(?:cmp|test)[bwlq]", sop) and len(sargs) == 2:
                if _IMM.fullmatch(sargs[0]) and regs[1]:
                    counters, fixed = [regs[1]], []
                elif regs[0] and regs[1] and sop.startswith("test") and regs[0] == regs[1]:
                    counters, fixed = [regs[0]], []
                elif regs[0] and regs[1] and sop.startswith("cmp") and regs[0] != regs[1]:
                    # Either may be the counter; the other must be fixed.
                    counters, fixed = None, regs
                else:
                    return None
            else:
                return None
        renamed = False
        for header, body in self.loops.items():
            if b not in body:
                continue
            successors = self.succ[b]
            exits = [s for s in successors if s not in body]
            if not (target == header or exits):
                continue
            if counters is None:
                # The bound must be fixed in the loop and public on entry.
                r1, r2 = fixed
                if any(self._counter(body, c, header, at) and self._invariant(body, k)
                       and self._public_on_entry(header, body, family=k)
                       for c, k in ((r1, r2), (r2, r1))):
                    return "counter loop"
            elif all(self._counter(body, c, header, at) for c in counters):
                return "counter loop"
            elif len(counters) == 1 and self._renamed_counter(body, counters[0], header, at):
                renamed = True
        return "renamed counter loop" if renamed else None

    def _stack_copies(self):
        """Indices of the calls the "stack copy" rule reads as a `memcpy` or
        `memset` of a constant length at stack addresses. Forward over the
        control-flow graph to a fixed point, must, then each call read once
        against what holds on every path into it."""
        state = {0: {"sp": "stack"}}
        work = [0]
        while work:
            b = work.pop()
            regs = dict(state[b])
            for i in self.blocks[b]:
                self._copy_transfer(regs, i)
            for t in self.succ[b]:
                merged = (dict(regs) if t not in state
                          else {f: v for f, v in state[t].items() if regs.get(f) == v})
                if t not in state or merged != state[t]:
                    state[t] = merged
                    work.append(t)
        found = set()
        for b, regs in state.items():
            regs = dict(regs)
            for i in self.blocks[b]:
                op, operands = self.ins[i]
                if op.startswith("call"):
                    callee = self._copy_callee(operands, regs)
                    if callee and self._copy_arguments(i, callee, regs):
                        found.add(i)
                self._copy_transfer(regs, i)
        return found

    def _copy_transfer(self, regs, i):
        """`regs` after instruction `i`: for each general-purpose register,
        "stack" where it holds the stack pointer plus an offset that only
        constants were added to, or ("got", symbol) where it holds what `movq
        symbol@GOTPCREL(%rip)` loaded. A register not in `regs` is unknown;
        the stack pointer is always "stack"."""
        op, operands = self.ins[i]
        if op.startswith("call"):
            # Rust functions in the file, memcpy and memset keep the System V
            # ABI, and so the callee-saved registers; anything else may not.
            name = operands[0].removesuffix("@PLT") if len(operands) == 1 else ""
            if self._copy_callee(operands, regs) or (
                    name in self.defined and name.startswith(_RUST_MANGLED)):
                for f in _X86_CALL_WRITES:
                    regs.pop(f, None)
            else:
                regs.clear()
            regs["sp"] = "stack"
            return
        written = _writes(op, operands)
        if written is None:
            regs.clear()
            regs["sp"] = "stack"
            return
        value = None
        dest = _family(operands[-1]) if operands else None
        if len(operands) == 2 and dest and operands[1] == _QWORD[dest]:
            src = operands[0]
            got = re.fullmatch(r"([\w.$]+)@GOTPCREL\(%rip\)", src)
            base = re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)?\((%\w+)\)", src)
            if op == "movq" and got:
                value = ("got", got[1])
            elif op == "leaq" and base and regs.get(_family(base[1])) == "stack":
                value = "stack"
            elif op == "movq" and _family(src) and src == _QWORD[_family(src)]:
                value = regs.get(_family(src))
            elif (re.fullmatch(r"(?:add|sub)q", op) and _IMM.fullmatch(src)
                  and regs.get(dest) == "stack"):
                value = "stack"
        for f in written:
            regs.pop(f, None)
        if value is not None:
            regs[dest] = value
        # The stack pointer moves only by constants in compiled Rust (its
        # pushes, pops and frame adjustments), and stays a stack address.
        regs["sp"] = "stack"

    @staticmethod
    def _copy_callee(operands, regs):
        """"memcpy" or "memset" if a call's operand is one of them: by name,
        through the GOT, or through a register holding its GOT entry."""
        if len(operands) != 1:
            return None
        target = operands[0]
        m = re.fullmatch(r"(memcpy|memset)(?:@PLT)?|\*(memcpy|memset)@GOTPCREL\(%rip\)", target)
        if m:
            return m[1] or m[2]
        family = _family(target[1:]) if target.startswith("*%") else None
        if family and target[1:] == _QWORD[family]:
            value = regs.get(family)
            if isinstance(value, tuple) and value[1] in {"memcpy", "memset"}:
                return value[1]
        return None

    def _copy_arguments(self, i, callee, regs):
        """Whether the call at `i` passes a constant length, set in its own
        basic block, and stack addresses, as `regs` holds them before it:
        rdi, and rsi for memcpy; for memset, rsi zeroed in the block."""
        last = {}
        for j in range(self.blocks[self.block_of[i]][0], i):
            op, operands = self.ins[j]
            if op.startswith("call"):
                # An earlier call in the block leaves both unknown.
                last = {}
                continue
            written = _writes(op, operands)
            if written is None:
                return False
            for f in written & {"d", "si"}:
                last[f] = (op, operands)
        length = last.get("d")
        if not (length and re.fullmatch(r"mov[lq]", length[0]) and _IMM.fullmatch(length[1][0])
                and length[1][1] in {"%edx", "%rdx"}):
            return False
        if regs.get("di") != "stack":
            return False
        if callee == "memcpy":
            return regs.get("si") == "stack"
        value = last.get("si")
        return bool(value and re.fullmatch(r"xor[lq]", value[0])
                    and _family(value[1][0]) == "si" and _family(value[1][1]) == "si")

    def _round_dispatch(self, i):
        """Whether the instruction before `i` is `cmp $10` or `cmp $12` on a
        register, in the same basic block: see the round-count dispatch rule."""
        if i < 1 or self.block_of[i - 1] != self.block_of[i]:
            return False
        op, operands = self.ins[i - 1]
        return bool(re.fullmatch(r"cmp[bwlq]?", op) and len(operands) == 2
                    and operands[0] in {"$10", "$12"} and _family(operands[1]) is not None)

    def _loop_guard(self, i):
        """Whether the `je`/`jne` at `i` is a loop-count guard: see the rule
        of that name."""
        b = self.block_of[i]
        if i < 1 or self.block_of[i - 1] != b or i != self.blocks[b][-1]:
            return False
        op, operands = self.ins[i - 1]
        if re.fullmatch(r"dec[lq]", op) and len(operands) == 1:
            reg = _family(operands[0])
        elif re.fullmatch(r"sub[lq]", op) and len(operands) == 2 and operands[0] == "$1":
            reg = _family(operands[1])
        else:
            return False
        target = self._target(self.ins[i][1])
        if reg is None or target is None:
            return False
        if any(b in body and target in body for body in self.loops.values()):
            return False  # a branch within a loop, which is not a guard
        past = self.blocks[target][0]
        for header, body in self.loops.items():
            if b in body or not self._counter(body, reg, header):
                continue
            for u in body:
                last = self.blocks[u][-1]
                jop, joperands = self.ins[last]
                if not (_JCC.fullmatch(jop) and self._target(joperands) == header):
                    continue
                if past > last and self._back_edge_counter(u) == reg:
                    return True
        return False

    def _back_edge_counter(self, b):
        """The register that the condition of block `b`'s last branch reads as
        a constant step, from the instruction before it in the same block."""
        last = self.blocks[b][-1]
        for j in range(last - 1, self.blocks[b][0] - 1, -1):
            if not _NO_FLAGS.fullmatch(self.ins[j][0]):
                return _step(*self.ins[j])
        return None

    def _constant_memset(self, i):
        b = self.block_of[i]
        last = {}
        for j in range(self.blocks[b][0], i):
            op, operands = self.ins[j]
            written = _writes(op, operands)
            if written is None:
                return False
            for family in written & {"d", "si", "di"}:
                last[family] = (op, operands)
        length, value, dest = last.get("d"), last.get("si"), last.get("di")
        return bool(
            length and re.fullmatch(r"mov[lq]", length[0]) and _IMM.fullmatch(length[1][0])
            and _family(length[1][1]) == "d"
            and value and re.fullmatch(r"xor[lq]", value[0])
            and _family(value[1][0]) == "si" and _family(value[1][1]) == "si"
            and dest and _family(dest[1][1]) == "di"
            and ((re.fullmatch(r"leaq", dest[0]) and re.fullmatch(r"-?\d*\(%rsp\)", dest[1][0]))
                 or (dest[0] == "movq" and dest[1][0] == "%rsp")))


# --- AArch64: loops over a public count -------------------------------------
#
# One rule, "counter loop", excuses a conditional branch in AArch64 code, and
# only in the probes AARCH64_EXCUSE_CEILINGS names, each up to its own count.
# It reads the GNU syntax rustc emits. It is the x86-64 rule's shape, no wider:
#
# The branch is the last instruction of its basic block, targets a label in
# the same function, and is a back edge or an exit of a natural loop (found
# from the control-flow graph by dominators). Its condition is a counter's:
#
# - `cbz`/`cbnz` on a register, or
# - `b.<cond>` whose flags come, within its own basic block, from
#   `subs`/`adds Xn, Xn, #imm`, `cmp`/`cmn Xn, #imm`, or `cmp Xn, Xm` of two
#   distinct registers. Every instruction between that one and the branch
#   must be one this checker knows does not set the flags.
#
# The register is a counter of that loop: every instruction in the loop that
# writes it is `add`, `sub`, `adds` or `subs` of an immediate to itself, and at
# least one is. For `cmp Xn, Xm` the other register must not be written
# anywhere in the loop. Every instruction in the loop must be one whose
# register writes this checker can list (A64_KNOWN); anything else -- a call,
# an indirect branch, an instruction not in the list -- voids the excuse for
# that loop. `tbz`/`tbnz` (a branch on one bit), `ccmp`/`ccmn` chains, `tst`,
# `ands`, flags from carries (`adcs`, `sbcs`), flags from loads or from data
# arithmetic, and `cmp` against memory are never excused.

# Instructions that set NZCV, and write their first operand (if a general
# register) as well.
_A64_FLAGS_ONLY = {"cmp", "cmn", "tst", "ccmp", "ccmn", "fcmp", "fcmpe", "fccmp", "fccmpe"}
_A64_FLAGS_AND_DEST = {"adds", "adcs", "subs", "sbcs", "ands", "bics", "negs", "ngcs"}
# Instructions that set no flags and write at most their first operand. The
# vector ones write no general-purpose register unless that operand is one
# (`fmov x0, d0`, `umov w0, v0.s[1]`).
_A64_DEST = {
    "add", "sub", "adc", "sbc", "and", "orr", "eor", "bic", "orn", "eon", "mov", "movz",
    "movn", "movk", "mvn", "neg", "ngc", "lsl", "lsr", "asr", "ror", "mul", "madd",
    "msub", "mneg", "smull", "umull", "smulh", "umulh", "smaddl", "umaddl", "smsubl",
    "umsubl", "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg",
    "ubfx", "sbfx", "ubfiz", "sbfiz", "bfi", "bfxil", "ubfm", "sbfm", "bfm", "extr",
    "rev", "rev16", "rev32", "rev64", "rbit", "clz", "cls", "sxtb", "sxth", "sxtw",
    "uxtb", "uxth", "adr", "adrp",
    # SIMD and FP.
    "fmov", "umov", "smov", "ins", "dup", "movi", "mvni", "ext", "not", "bsl", "bit",
    "bif", "pmull", "pmull2", "aese", "aesd", "aesmc", "aesimc", "sha256h", "sha256h2",
    "sha256su0", "sha256su1", "sha512h", "sha512h2", "sha512su0", "sha512su1", "eor3",
    "bcax", "rax1", "xar", "zip1", "zip2", "uzp1", "uzp2", "trn1", "trn2", "shl", "ushr",
    "sshr", "ushll", "ushll2", "sshll", "sshll2", "xtn", "xtn2", "addp", "cmeq", "cmhi",
    "cmhs", "cmgt", "cmge", "uaddw", "uaddw2", "usubw", "usubw2", "umlal", "umlal2",
    "umull2", "shrn", "shrn2", "sli", "sri", "usra", "ssra", "tbl",
}
_A64_LOADS = {
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh",
    "ldursb", "ldursh", "ldursw", "ldp", "ldpsw", "ldnp", "ld1", "ld2", "ld3", "ld4",
    "ld1r", "ldar", "ldarb", "ldarh",
}
_A64_STORES = {
    "str", "strb", "strh", "stur", "sturb", "sturh", "stp", "stnp", "st1", "st2", "st3",
    "st4", "stlr", "stlrb", "stlrh",
}
_A64_NOTHING = {"nop", "hint", "prfm", "prfum", "ret", "b"}
_A64_CONDITIONAL = re.compile(r"b\.(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al|nv)")
A64_KNOWN = (_A64_FLAGS_ONLY | _A64_FLAGS_AND_DEST | _A64_DEST | _A64_LOADS | _A64_STORES
             | _A64_NOTHING | {"cbz", "cbnz", "tbz", "tbnz"})
_A64_IMM = re.compile(r"#-?(?:0x[0-9a-f]+|\d+)")


def _a64_family(operand):
    """The general-purpose register an operand names, as `x0`..`x30` or `sp`,
    or None for anything else: the zero register, an immediate, memory, a
    vector register."""
    o = operand.strip().lower()
    m = re.fullmatch(r"[xw]([0-9]|[12][0-9]|30)", o)
    if m:
        return f"x{m[1]}"
    return {"sp": "sp", "wsp": "sp", "fp": "x29", "lr": "x30"}.get(o)


def _a64_operands(text):
    """Operands of an AArch64 instruction, split at commas outside `[]` and
    `{}`."""
    parts, depth, current = [], 0, ""
    for ch in text:
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        parts.append(current.strip())
    return parts


def _a64(line):
    """(mnemonic, operands) of an AArch64 line, comments removed."""
    line = re.split(r"\s*//", line, maxsplit=1)[0].strip()
    fields = line.split(None, 1)
    op = fields[0].lower() if fields else ""
    return op, (_a64_operands(fields[1]) if len(fields) == 2 else [])


def _a64_writeback(operands):
    """The base register a pre- or post-indexed access writes back, or None."""
    for k, o in enumerate(operands):
        if o.startswith("["):
            base = _a64_family(o[1:].split(",")[0].rstrip("]!"))
            if o.endswith("!") or k + 1 < len(operands):
                return base
            return None
    return None


def _a64_writes(op, operands):
    """General-purpose registers an AArch64 instruction may write, as
    families; None for an instruction not in A64_KNOWN (a call, an indirect
    branch, anything this does not list), which voids any loop it is in."""
    if op in _A64_NOTHING or op in _A64_FLAGS_ONLY or _A64_CONDITIONAL.fullmatch(op) \
            or op in {"cbz", "cbnz", "tbz", "tbnz"}:
        return set()
    if op in _A64_DEST or op in _A64_FLAGS_AND_DEST:
        f = _a64_family(operands[0]) if operands else None
        return {f} if f else set()
    if op in _A64_LOADS or op in _A64_STORES:
        written = set()
        if op in _A64_LOADS and operands and not operands[0].startswith("{"):
            dests = operands[:2] if op in {"ldp", "ldpsw", "ldnp"} else operands[:1]
            written |= {f for f in map(_a64_family, dests) if f}
        base = _a64_writeback(operands)
        if base:
            written.add(base)
        return written
    return None


def _a64_step(op, operands):
    """The family a constant step writes: `add`, `sub`, `adds` or `subs` of an
    immediate to a register, into itself. None for anything else."""
    if (op in {"add", "sub", "adds", "subs"} and len(operands) == 3
            and _A64_IMM.fullmatch(operands[2])):
        f = _a64_family(operands[0])
        if f and f != "sp" and f == _a64_family(operands[1]):
            return f
    return None


class A64Body(X86Body):
    """One AArch64 function body's control-flow graph, its natural loops, and
    the findings in it the AArch64 rule excuses, by index into
    `instructions_of(lines)`."""

    def __init__(self, lines, defined=()):
        self.rules = {}
        self.defined = defined
        self.ins, labels = [], {}
        for line in lines:
            text = line.strip()
            if text.endswith(":") and not text.startswith(("#", "@", "//")):
                labels[text[:-1]] = len(self.ins)
                continue
            if not text or text.startswith((".", "#", "@", "//")):
                continue
            self.ins.append(_a64(line))
        n = len(self.ins)
        self.labels = labels
        if not n:
            return
        leaders = {0} | {i for i in labels.values() if i < n}
        for i, (op, _) in enumerate(self.ins):
            if self._transfers(op) and i + 1 < n:
                leaders.add(i + 1)
        starts = sorted(leaders)
        self.block_of = {}
        self.blocks = []
        for b, st in enumerate(starts):
            e = starts[b + 1] if b + 1 < len(starts) else n
            self.blocks.append(range(st, e))
            for i in range(st, e):
                self.block_of[i] = b
        succ = []
        for b, r in enumerate(self.blocks):
            op, operands = self.ins[r[-1]]
            nxt = [self.block_of[r[-1] + 1]] if r[-1] + 1 < n else []
            target = self._target(operands[-1:])
            if op == "b":
                succ.append([target] if target is not None else [])
            elif self._conditional(op):
                succ.append(([target] if target is not None else []) + nxt)
            elif self._transfers(op):
                succ.append([])
            else:
                succ.append(nxt)
        self.succ = succ
        self.loops = self._natural_loops()
        for i, (op, operands) in enumerate(self.ins):
            if self._conditional(op) and self._excused(i, op, operands):
                self.rules[i] = "counter loop"

    @staticmethod
    def _conditional(op):
        return bool(_A64_CONDITIONAL.fullmatch(op)) or op in {"cbz", "cbnz", "tbz", "tbnz"}

    def _transfers(self, op):
        return (self._conditional(op) or op in {"b", "br", "ret", "eret"}
                or op.startswith(("br", "ret", "b.")))

    def _counter(self, body, family):
        stepped = False
        for b in body:
            for i in self.blocks[b]:
                op, operands = self.ins[i]
                written = self._loop_writes(op, operands)
                if written is None:
                    return False
                if family in written:
                    if _a64_step(op, operands) != family:
                        return False
                    stepped = True
        return stepped

    def _invariant(self, body, family):
        for b in body:
            for i in self.blocks[b]:
                written = self._loop_writes(*self.ins[i])
                if written is None or family in written:
                    return False
        return True

    def _loop_writes(self, op, operands):
        """As `X86Body._loop_writes`: a `bl` to a function in the same file
        writes x0 to x18 and the link register, as the AAPCS64 lets it."""
        if (op == "bl" and len(operands) == 1 and operands[0] in self.defined
                and operands[0].startswith(_RUST_MANGLED)):
            return _A64_CALL_WRITES
        return _a64_writes(op, operands)

    def _excused(self, i, op, operands):
        b = self.block_of[i]
        target = self._target(operands[-1:])
        if target is None or i != self.blocks[b][-1]:
            return False
        if op in {"cbz", "cbnz"}:
            if len(operands) != 2 or not _a64_family(operands[0]):
                return False
            counters, fixed = [_a64_family(operands[0])], None
        elif _A64_CONDITIONAL.fullmatch(op) and len(operands) == 1:
            source = None
            for j in range(i - 1, self.blocks[b][0] - 1, -1):
                prev_op, prev = self.ins[j]
                if prev_op in _A64_FLAGS_ONLY or prev_op in _A64_FLAGS_AND_DEST:
                    source = (prev_op, prev)
                    break
                if _a64_writes(prev_op, prev) is None:
                    return False
            if source is None:
                return False
            sop, sargs = source
            if sop in {"subs", "adds"}:
                step = _a64_step(sop, sargs)
                if not step:
                    return False
                counters, fixed = [step], None
            elif sop in {"cmp", "cmn"} and len(sargs) == 2:
                r0, r1 = _a64_family(sargs[0]), _a64_family(sargs[1])
                if r0 and r0 != "sp" and _A64_IMM.fullmatch(sargs[1]):
                    counters, fixed = [r0], None
                elif sop == "cmp" and r0 and r1 and r0 != r1 and "sp" not in (r0, r1):
                    counters, fixed = None, (r0, r1)
                else:
                    return False
            else:
                return False
        else:
            return False
        for header, body in self.loops.items():
            if b not in body:
                continue
            exits = [s for s in self.succ[b] if s not in body]
            if not (target == header or exits):
                continue
            if counters is None:
                r0, r1 = fixed
                if ((self._counter(body, r0) and self._invariant(body, r1))
                        or (self._counter(body, r1) and self._invariant(body, r0))):
                    return True
            elif all(self._counter(body, c) for c in counters):
                return True
        return False


_external_cache = {}


def external_body(target, symbol):
    """The instructions of a runtime-library routine, from the toolchain's
    own compiler_builtins for `target`.

    Fails closed: without llvm-objdump (`rustup component add llvm-tools`) or
    without the symbol, the call is not verified and so is not allowed.
    """
    key = (target, symbol)
    if key in _external_cache:
        return _external_cache[key]
    # The pinned toolchain's sysroot, the one the probes were linked against.
    sysroot = Path(subprocess.run(["rustc", "--print", "sysroot"], check=True, cwd=HARNESS,
                                  capture_output=True, text=True).stdout.strip())
    libs = sorted((sysroot / "lib/rustlib" / target / "lib").glob("libcompiler_builtins-*.rlib"))
    tools = sorted((sysroot / "lib/rustlib").glob("*/bin/llvm-objdump*"))
    if not libs or not tools:
        raise ValueError(f"{target}: cannot verify {symbol}: compiler_builtins or llvm-objdump "
                         "not found (rustup component add llvm-tools)")
    out = subprocess.run([str(tools[0]), "-d", "--no-show-raw-insn",
                          f"--disassemble-symbols={symbol}", str(libs[0])],
                         check=True, capture_output=True, text=True).stdout
    body, inside = [], False
    for line in out.splitlines():
        if re.match(r"^[0-9a-f]+ <" + re.escape(symbol) + r">:", line):
            if inside:
                raise ValueError(f"{target}: {symbol} is defined more than once")
            inside = True
            continue
        if inside:
            m = re.match(r"^\s*[0-9a-f]+:\s+(.+)$", line)
            if m:
                body.append("\t" + m[1].strip())
            elif not line.strip():
                inside = False
    if not body:
        raise ValueError(f"{target}: {symbol} not found in {libs[0].name}")
    _external_cache[key] = body
    return body


def x86_bodies(probe, functions, cache=None):
    """{name: X86Body} for the probe and every function it reaches by a direct
    call or tail jump, each built knowing which of its argument registers and
    stack arguments hold a public value on entry: for the probe, those
    X86_PUBLIC_ARGUMENTS names;
    for a callee, those that every call reaching it passes public ("const" or
    "arg" in `X86Body._frame`), with that origin. Starts from no callee
    argument public and adds what the calls show, to a fixed point. `cache`,
    a dict, keeps bodies across probes."""
    cache = {} if cache is None else cache
    declared = {f: frozenset({"arg"}) for f in X86_PUBLIC_ARGUMENTS.get(probe, ())}
    args = {probe: declared}
    for _ in range(64):
        built, sites, stack = {}, {}, [probe]
        while stack:
            name = stack.pop()
            if name in built:
                continue
            given = args.get(name, {})
            key = (name, tuple(sorted(given.items(), key=lambda item: item[0])))
            if key not in cache:
                cache[key] = X86Body(functions[name], functions, given,
                                     shared=cache.setdefault("reads only", {}))
            built[name] = cache[key]
            for callee, org in built[name].call_arguments().items():
                prev = sites.get(callee)
                sites[callee] = org if prev is None else _unite_arguments(prev, org)
                stack.append(callee)
        new = {probe: declared}
        for callee, org in sites.items():
            public = {f: o for f, o in org.items() if o <= _PUBLIC}
            if callee == probe:
                # A probe that calls itself keeps only what every call passes.
                public = {f: o | declared[f] for f, o in public.items() if f in declared}
            new[callee] = public
        if new == args:
            return built
        args = new
    raise ValueError(f"{probe}: the arguments passed between its functions did not settle")


def inspect(assembly, target, excused=None, only=None):
    """Forbidden instructions in the probes, as findings.

    `excused`, a Counter if given, receives a count per rule of the findings
    `excuse` allowed; whether those exceed EXCUSE_CEILINGS is for the caller.
    `only`, if given, names the probes to read (every probe must still be in
    the file); FEATURE_BUILDS reads a few.
    """
    failures = []
    # Every probe of the target, and any `only` names besides (X86_ADX_BUILD).
    required = symbols_for(target)
    required += tuple(s for s in only or () if s not in required)
    functions = bodies(assembly, required)
    externals = VERIFIED_EXTERNAL.get(target, ())
    excusable = target in EXCUSE_CEILINGS
    x86 = target.startswith("x86_64")
    a64 = target.startswith("aarch64")
    if excused is None:
        excused = collections.Counter()

    def walk(probe, name, lines, seen):
        ins = instructions_of(lines)
        pools = pool_jumps(lines) if target.startswith("thumb") else set()
        loops = ((x86_built[probe].get(name) or X86Body(lines, functions)).rules
                 if x86 and probe in X86_EXCUSE_CEILINGS
                 else A64Body(lines, functions).rules if a64 and probe in AARCH64_EXCUSE_CEILINGS
                 else {})
        ceilings = (X86_EXCUSE_CEILINGS if x86 else AARCH64_EXCUSE_CEILINGS).get(probe, {})
        for i, line in enumerate(ins):
            callee = called(line, target, functions)
            if callee is not None:
                if callee not in seen:
                    seen.add(callee)
                    walk(probe, callee, functions[callee], seen)
                continue
            op, operands = _split(line)
            external = next((s for s in externals if operands == [s]
                             and op in {"bl", "call", "tail"}), None)
            if external is not None:
                if external not in seen:
                    seen.add(external)
                    walk(probe, external, external_body(target, external), seen)
                continue
            # Never excused: no loop or shape rule below applies to it.
            if mask_move(line, target):
                where = probe if name == probe else f"{probe} -> {name}"
                failures.append(f"{where}: {line.strip()} (a vector sign-mask move)")
                continue
            if not forbidden(line, target):
                continue
            # x86-64 and aarch64: counted per probe, and only in the probes
            # listed.
            if loops.get(i) in ceilings:
                excused[(probe, loops[i])] += 1
                continue
            rule = excuse(target, ins, i) if excusable and probe in P256 else None
            # The Ed25519 scalar probes are straight-line by construction;
            # the one shape excused in them is a jump over a literal pool.
            if probe in ED25519 and i in pools:
                rule = "literal-pool jump"
            # A rule excuses only on a target it was reviewed for.
            if rule is not None and rule in EXCUSE_CEILINGS[target]:
                excused[rule] += 1
                continue
            where = probe if name == probe else f"{probe} -> {name}"
            failures.append(f"{where}: {line.strip()}")

    # x86-64: every body a listed probe reaches, built once per probe with the
    # public values its argument registers hold (`x86_bodies`).
    x86_built, cache = {}, {}
    for name in symbols_for(target) if only is None else only:
        if not instructions_of(functions[name]):
            failures.append(f"{name}: empty body")
        if x86 and name in X86_EXCUSE_CEILINGS:
            x86_built[name] = x86_bodies(name, functions, cache)
        walk(name, name, functions[name], {name})
    return failures


# Probes whose kernels must leave no working value in a vector register: the
# last inline-assembly block a probe runs that names a vector register (its
# own, or a callee's, followed as `inspect` follows calls) must end by zeroing
# every vector register that any block in the probe names -- `vzeroall` for
# xmm0-15 and their ymm/zmm extensions, or a zeroing idiom (`pxor x, x` and
# its VEX/EVEX forms) per register. Hardening, not constant time: a register
# left holding a round key or a selected entry is not a timing leak. The
# vector registers the compiler's own code writes before that block (building
# a mask, say) count as named, since the block must wipe them too; what it
# does after the block (copying a result out) is outside the check.
# docs/CONSTANT_TIME.md, "Registers and stack after a kernel".
X86_WIPED = (
    "ct_aes128_aesni_expand", "ct_aes192_aesni_expand", "ct_aes256_aesni_expand",
    "ct_gcm_clmul8_seal", "ct_gcm_clmul8_open", "ct_gcm_clmul8_group",
    "ct_gcm_vaes256_seal", "ct_gcm_vaes256_open", "ct_gcm_vaes256_group",
    "ct_gcm_vaes512_seal", "ct_gcm_vaes512_open",
    "ct_gcm_vaes512x32_seal", "ct_gcm_vaes512x32_open",
    "ct_p256_ifma_double", "ct_p256_ifma_add", "ct_p256_ifma_madd", "ct_p256_ifma_madd4",
    "ct_p256_ifma_from_fp", "ct_p256_ifma_to_fp", "ct_p256_ifma_to_fp4",
    "ct_p256_proj_double_n", "ct_p256_proj_add_ct",
    "ct_x25519_ifma_ladder",
    "ct_p384_ifma_double", "ct_p384_ifma_add", "ct_p384_ifma_madd", "ct_p384_ifma_madd4",
    "ct_p384_ifma_from_fp", "ct_p384_ifma_to_fp", "ct_p384_ifma_to_fp4",
    "ct_ed25519_fe64_scan", "ct_ed25519_fe64_madd_ext2_scan",
    "ct_rsa_select_2048", "ct_rsa_select32_2048", "ct_rsa_select32_avx2_1024",
    "ct_rsa_select32_avx2_1536", "ct_rsa_select32_avx2_2048",
    "ct_rsa_ifma_pow_1024", "ct_rsa_ifma_pow_1536", "ct_rsa_ifma_pow_2048",
    "ct_rsa_ifma_pow2_1024", "ct_rsa_ifma_pow2_1536", "ct_rsa_ifma_pow2_2048",
    "ct_chacha20_zmm_group", "ct_chacha20_zmm_groups2",
    "ct_chacha20_short_pair_vl", "ct_chacha20_short_pair_vl_xor",
    "ct_chacha20_short_quad", "ct_keccak_x8_permute",
    "ct_keccak_x4_permute_avx512vl",
    "ct_blake3_hash8", "ct_blake3_parents8", "ct_poly1305_ifma",
    "ct_aes256_vaes512_ctr", "ct_aes256_vaes512_ctr_le32",
    "ct_aes256_vaes512_xts_encrypt", "ct_aes256_vaes512_xts_decrypt",
    "ct_aes256_vaes512_cbc_decrypt", "ct_polyval_vpclmul512",
    "ct_aes256_vaes512_ctr_g1", "ct_aes256_vaes512_ctr_le32_g1",
    "ct_aes256_vaes512_xts_encrypt_g1", "ct_aes256_vaes512_xts_decrypt_g1",
    "ct_aes256_vaes512_cbc_decrypt_g1", "ct_polyval_vpclmul512_g1",
)

_VECTOR_REGISTER = re.compile(r"%[xyz]mm(\d+)\b")
_ZEROING = {"pxor", "vpxor", "vpxord", "vpxorq", "xorps", "vxorps", "xorpd", "vxorpd"}


def zeroed_at_end(block):
    """The vector registers known to be zero when a block ends, read forward:
    `vzeroall` zeroes xmm0-15, a zeroing idiom its register, and any other
    instruction whose destination (AT&T: the last operand) is a vector
    register makes that register unknown again. A store of a zeroed register
    (the ChaCha20 kernel wipes its scratch from `zmm0` after `vzeroall`)
    changes nothing."""
    zeroed = set()
    for line in block:
        op, operands = _split(line)
        if op == "vzeroall":
            zeroed |= set(range(16))
            continue
        regs = [_VECTOR_REGISTER.fullmatch(o) for o in operands]
        if op in _ZEROING and operands and all(regs) and len({r[1] for r in regs}) == 1:
            zeroed.add(int(regs[0][1]))
            continue
        if operands and regs[-1]:
            zeroed.discard(int(regs[-1][1]))
    return zeroed


def wipe_failures(assembly, target):
    """A finding for each X86_WIPED probe whose last vector-touching assembly
    block does not end by zeroing every vector register its blocks name."""
    if not target.startswith("x86_64"):
        return []
    functions = bodies(assembly, symbols_for(target))
    failures = []
    for probe in X86_WIPED:
        blocks = []
        # (blocks completed so far, register) for each vector register the
        # compiler's own code, outside any block, writes.
        compiled = []

        def walk(lines, seen):
            # Each block in order, a callee's at its call.
            current = None
            for line in lines:
                text = line.strip()
                callee = None if current is not None else called(line, target, functions)
                if callee is not None:
                    if callee not in seen:
                        seen.add(callee)
                        walk(functions[callee], seen)
                    continue
                if text.startswith("#APP"):
                    current = []
                elif text.startswith("#NO_APP"):
                    if current is not None:
                        block = instructions_of(current)
                        if any(_VECTOR_REGISTER.search(l) for l in block) or any(
                                _split(l)[0] in {"vzeroall", "vzeroupper"} for l in block):
                            blocks.append(block)
                    current = None
                elif current is not None:
                    current.append(line)
                elif text and not text.startswith((".", "#")) and not text.endswith(":"):
                    op, operands = _split(line)
                    last = _VECTOR_REGISTER.fullmatch(operands[-1]) if operands else None
                    if last:
                        compiled.append((len(blocks), int(last[1])))

        walk(functions[probe], {probe})
        if not blocks:
            failures.append(f"{probe}: no assembly block names a vector register")
            continue
        used = {int(n) for block in blocks for l in block for n in _VECTOR_REGISTER.findall(l)}
        # Registers the compiler wrote before the last block are in play too:
        # the block has to wipe what was built in them, not only what it names.
        used |= {n for done, n in compiled if done < len(blocks)}
        missing = used - zeroed_at_end(blocks[-1])
        if missing:
            failures.append(f"{probe}: vector registers not zeroed after its last kernel: "
                            + ", ".join(f"{n}" for n in sorted(missing)))
    return failures


# Probes that are a whole clear of the vector registers, chosen at run time by
# what the CPU has: every path through the probe to a return must leave zero
# every vector register the CPU on that path has. That is xmm0-15 (with their
# ymm and zmm extensions, by `vzeroall`, or by a zeroing idiom per register)
# on every path, and on a path that names any AVX-512 register (zmm16-31 or
# a mask register), which runs only on a CPU with AVX-512F, all of zmm0-31
# and k1-k7 too (`kxor[bwdq] k, k, k` zeroes a mask register). At least one
# path must be such an AVX-512 path, so that the AVX-512 clear cannot be
# dropped whole. Read per path through the control-flow graph, not by the
# last block as X86_WIPED is, because the clears on the different paths are
# different blocks. A direct call into a body in the same file is followed:
# the callee is read path by path from the state at the call, and each state
# it returns with continues after the call, so a register is zero after the
# call only if the callee zeroes it, or leaves it zero, on every path. That is
# how the AVX-512 clear is read where the build lacks AVX-512F, since it is a
# function of its own there (ic-core's vregs.rs, `clear_avx512_undeclared`).
# Any other call, or a jump out of the body, fails. A legacy-SSE `xorps`
# counts as zeroing its register, which on the path that runs it (no AVX) is
# all there is of it. k0 is not required: nothing can clear it (ic-core's
# vregs.rs). docs/CONSTANT_TIME.md, "Two probes for IronProof" and "AVX-512
# writes the compiler was not told about".
X86_WIPED_ALL = ("ct_vregs_wipe",)

_MASK_REGISTER = re.compile(r"%k([0-7])\b")


def _clear_paths(label, lines, functions, zeroed, wide, found, stack):
    """The states, `(registers zero, whether the path named AVX-512)`, with
    which the body `lines` returns on each path, entered with `zeroed` and
    `wide`. Calls into bodies in `functions` are followed (not into one
    already on `stack`); anything that cannot be followed adds a finding to
    `found` and ends that path."""
    body = X86Body(lines, functions)
    returned = set()
    if not body.ins:
        found.add(f"{label}: empty body")
        return returned
    seen = set()
    # (block, instruction offset in it, registers zero so far, AVX-512 named)
    work = [(0, 0, frozenset(zeroed), wide)]
    while work:
        state = work.pop()
        if state in seen:
            continue
        seen.add(state)
        b, offset, zeroed, wide = state
        zeroed = set(zeroed)
        block = body.blocks[b]
        ended = False
        for i in block[offset:]:
            op, operands = body.ins[i]
            if op.startswith("call"):
                callee = operands[0].removesuffix("@PLT") if len(operands) == 1 else None
                if callee not in functions or callee in stack:
                    found.add(f"{label}: a call or a jump out of the body, not followed")
                else:
                    after = _clear_paths(f"{label} -> {callee}", functions[callee], functions,
                                         zeroed, wide, found, stack | {callee})
                    if not after:
                        found.add(f"{label} -> {callee}: no path reaches a return")
                    rest = i + 1 - block.start
                    for z, w in after:
                        if rest < len(block):
                            work.append((b, rest, z, w))
                        else:
                            work.extend((t, 0, z, w) for t in body.succ[b])
                ended = True
                break
            if op in {"jmp", "jmpq"} and body._target(operands) is None:
                found.add(f"{label}: a call or a jump out of the body, not followed")
                ended = True
                break
            vectors = [int(n) for o in operands for n in _VECTOR_REGISTER.findall(o)]
            masks = [100 + int(n) for o in operands for n in _MASK_REGISTER.findall(o)]
            if any(n >= 16 for n in vectors) or masks:
                wide = True
            if op == "vzeroall":
                zeroed |= frozenset(range(16))
            elif (op in _ZEROING and operands and len(set(operands)) == 1
                  and len(vectors) == len(operands)):
                zeroed.add(vectors[0])
            elif (re.fullmatch(r"kxor[bwdq]", op) and operands and len(set(operands)) == 1
                  and len(masks) == len(operands)):
                zeroed.add(masks[0])
            elif operands:
                last = operands[-1]
                zeroed -= {int(n) for n in _VECTOR_REGISTER.findall(last)
                           if _VECTOR_REGISTER.fullmatch(last)}
                zeroed -= {100 + int(n) for n in _MASK_REGISTER.findall(last)
                           if _MASK_REGISTER.fullmatch(last)}
            if op.startswith("ret"):
                returned.add((frozenset(zeroed), wide))
                ended = True
                break
        if not ended:
            for t in body.succ[b]:
                work.append((t, 0, frozenset(zeroed), wide))
    return returned


def full_clear_failures(assembly, target, only=None):
    """A finding for each X86_WIPED_ALL probe (or each of `only` that is in
    it) with a path to a return on which a vector register its CPU has is
    not zero."""
    if not target.startswith("x86_64"):
        return []
    functions = bodies(assembly, symbols_for(target))
    low = frozenset(range(16))
    avx512 = frozenset(range(32)) | frozenset(100 + k for k in range(1, 8))
    failures = []
    for probe in X86_WIPED_ALL:
        if only is not None and probe not in only:
            continue
        found = set()
        returned = _clear_paths(probe, functions[probe], functions, frozenset(), False,
                                found, frozenset({probe}))
        for zeroed, wide in returned:
            missing = (avx512 if wide else low) - zeroed
            if missing:
                found.add(f"{probe}: a path to a return leaves "
                          + ", ".join(f"k{n - 100}" if n >= 100
                                      else f"zmm{n}" if n >= 16 else f"xmm{n}"
                                      for n in sorted(missing))
                          + " not zeroed" + (" (AVX-512 path)" if wide else ""))
        if not returned:
            if not any(f.endswith("empty body") for f in found):
                found.add(f"{probe}: no path reaches a return")
        elif not any(wide for _, wide in returned):
            found.add(f"{probe}: no path clears the AVX-512 registers")
        failures.extend(sorted(found))
    return failures


# Probes whose frames must hold nothing but zeros where they stored when they
# return (docs/CONSTANT_TIME.md, "The selects' entry and sign, into the
# caller's memory"): the reads of a window by a secret digit. Read on the
# 64-bit targets, x86-64 and aarch64, following calls; each function is read
# in its own frame. A store counts as cleared when a later store of zeros
# covers it. Exempt: a callee-saved register stored before the function has
# written it (the caller's value, saved to be restored), the address of a
# stack slot (the address `black_box` stores for `ScanMasks`), and an
# immediate constant. A stack address passed to a call, or a store this
# cannot place, fails. On x86-64 arithmetic into the frame (`orq %r11,
# -88(%rsp)`) is a store, and never a clear.
STACK_CLEAN = (
    "ct_p384_comb_select", "ct_p256_table_select",
    "ct_p256_window_select", "ct_p384_window_select",
    # The vector scans the selects hand the one-hot masks to by address, on
    # x86-64 only (docs/CONSTANT_TIME.md, "The scalar and the entry in the
    # multiplications' frames"): P-256's generator-table scan on AVX2 and the
    # IFMA multiplications' window scan, at P-256's and P-384's widths. Each
    # caller wipes the masks right after the call; these hold the kernels
    # themselves to storing nothing in their own frames. (The IFMA selects,
    # `ct_p256_ifma_select` and `ct_p384_ifma_select`, pass the masks' address
    # to the out-of-line kernel, which this rule refuses on principle.)
    "ct_p256_scan_avx2", "ct_p256_ifma_scan", "ct_p384_ifma_scan",
    "ct_p256_proj_scan16",
    "ct_p521_adx_scan_affine",
)

_X86_CALLEE_SAVED = frozenset({"b", "bp", "r12", "r13", "r14", "r15"})
_A64_CALLEE_SAVED = frozenset({f"x{k}" for k in range(19, 31)}
                              | {f"v{k}" for k in range(8, 16)})
_X86_ARGS = frozenset({"di", "si", "d", "c", "r8", "r9"})
_X86_STORE_SIZE = {"b": 1, "w": 2, "l": 4, "q": 8}
_X86_VECTOR = re.compile(r"%([xyz])mm(\d+)")
# AT&T memory: displacement, base, and an index with an optional scale
# (`-88(%rsp,%r10)` is scale one).
_X86_STACK_MEM = re.compile(r"(-?\d+)?\(%(\w+)(?:,%(\w+)(?:,(\d))?)?\)")
_X86_ZEROING = {"xor", "xorl", "xorq", "pxor", "vpxor", "vpxord", "vpxorq", "xorps",
                "vxorps", "xorpd", "vxorpd"}


def _x86_store(op, operands):
    """(size, memory operand, source) when the instruction stores to memory;
    None otherwise."""
    if len(operands) != 2 or not _X86_STACK_MEM.fullmatch(operands[1].split("ptr ")[-1]):
        return None
    src, dst = operands
    if not re.fullmatch(r"v?mov\w*|set\w+", op):
        return None
    v = _X86_VECTOR.fullmatch(src)
    if v:
        size = {"x": 16, "y": 32, "z": 64}[v[1]]
        if op in {"movq", "vmovq", "movsd", "vmovsd", "movlps", "movhps", "vmovlps",
                  "vmovhps"}:
            size = 8
        elif op in {"movd", "vmovd", "movss", "vmovss"}:
            size = 4
        return size, dst, src
    return _X86_STORE_SIZE.get(op[-1], 8), dst, src


# Arithmetic with a memory destination: it stores into memory as a move does,
# a value made from what was there and its source.
_X86_RMW2 = re.compile(r"(?:add|sub|and|or|xor|adc|sbb|shl|shr|sar|rol|ror)[bwlq]?")
_X86_RMW1 = re.compile(r"(?:inc|dec|neg|not|shl|shr|sar)[bwlq]?")


def _x86_rmw(op, operands):
    """(size, memory operand) when the instruction is arithmetic that stores
    its result into memory (`orq %r11, -88(%rsp)`, `negq 8(%rsp)`); None
    otherwise. For STACK_CLEAN only: `_writes_slot` keeps its own widths."""
    if len(operands) == 2 and _X86_RMW2.fullmatch(op):
        dst = operands[1]
    elif len(operands) == 1 and _X86_RMW1.fullmatch(op):
        dst = operands[0]
    else:
        return None
    if not _X86_STACK_MEM.fullmatch(dst.split("ptr ")[-1]):
        return None
    return _X86_STORE_SIZE.get(op[-1], 8), dst


def _x86_residue(lines):
    findings = []
    delta = 0  # bytes %rsp is below its value at entry
    written = set()  # GPR families and vector register numbers written
    zero = set()  # registers known to hold zero
    stack_regs = {"sp": 0}  # registers holding a stack address: entry-relative offset
    dirty = {}  # entry-relative byte -> the store that left it
    for line in instructions_of(lines):
        op, operands = _att(line)
        text = line.strip()
        if op.startswith("ret") or op.startswith("j"):
            continue
        if op.startswith("push"):
            delta += 8
            f = _family(operands[0]) if operands else None
            if not (f in _X86_CALLEE_SAVED and f not in written):
                for b in range(-delta, -delta + 8):
                    dirty[b] = text
            stack_regs["sp"] = -delta
            continue
        if op.startswith("pop"):
            delta -= 8
            f = _family(operands[0]) if operands else None
            if f:
                written.add(f)
                zero.discard(f)
                stack_regs.pop(f, None)
            stack_regs["sp"] = -delta
            continue
        if len(operands) == 2 and operands[1] == "%rsp" and _IMM.fullmatch(operands[0]):
            n = int(operands[0][1:], 0)
            if op in {"subq", "sub"}:
                delta += n
            elif op in {"addq", "add"}:
                delta -= n
            else:
                findings.append(f"stack pointer not followed: {text}")
                return findings
            stack_regs["sp"] = -delta
            continue
        if op.startswith("call"):
            for f in _X86_ARGS:
                if f in stack_regs:
                    findings.append(f"stack address passed to a call: {text}")
                    break
            for f in _X86_CALL_WRITES:
                written.add(f)
                zero.discard(f)
                stack_regs.pop(f, None)
            continue
        store = _x86_store(op, operands)
        if store:
            size, dst, src = store
            m = _X86_STACK_MEM.fullmatch(dst.split("ptr ")[-1])
            base = _family("%" + m[2])
            if base in stack_regs:
                if m[3]:
                    findings.append(f"indexed store into the stack: {text}")
                    continue
                at = stack_regs[base] + int(m[1] or 0)
                sf = _family(src)
                v = _X86_VECTOR.fullmatch(src)
                key = sf if sf else (int(v[2]) if v else None)
                if src == "$0" or (key is not None and key in zero):
                    for b in range(at, at + size):
                        dirty.pop(b, None)
                elif src.startswith("$") or (sf in stack_regs):
                    continue
                elif sf in _X86_CALLEE_SAVED and sf not in written:
                    continue
                else:
                    for b in range(at, at + size):
                        dirty[b] = text
            continue
        rmw = _x86_rmw(op, operands)
        if rmw:
            # Never a clear: what it leaves depends on what was there. With
            # an immediate source it leaves a clean slot a constant and a
            # dirty one dirty, so it changes nothing here; with a register,
            # even one holding zero, its bytes are left to be cleared.
            size, dst = rmw
            m = _X86_STACK_MEM.fullmatch(dst.split("ptr ")[-1])
            base = _family("%" + m[2])
            if base in stack_regs:
                if m[3]:
                    findings.append(f"indexed store into the stack: {text}")
                elif len(operands) == 1 or not operands[0].startswith("$"):
                    at = stack_regs[base] + int(m[1] or 0)
                    for b in range(at, at + size):
                        dirty[b] = text
            continue
        # Register effects.
        if op in _X86_ZEROING and len(operands) == 2 and operands[0] == operands[1]:
            f = _family(operands[1])
            v = _X86_VECTOR.fullmatch(operands[1])
            key = f if f else (int(v[2]) if v else None)
            if key is not None:
                written.add(key)
                zero.add(key)
                stack_regs.pop(key, None)
            continue
        lea = re.fullmatch(r"lea[lq]?", op) and len(operands) == 2
        if lea:
            m = _X86_STACK_MEM.fullmatch(operands[0])
            f = _family(operands[1])
            if m and not m[3] and _family("%" + m[2]) in stack_regs and f:
                stack_regs[f] = stack_regs[_family("%" + m[2])] + int(m[1] or 0)
                written.add(f)
                zero.discard(f)
                continue
        if op in {"movq", "mov"} and len(operands) == 2 and _family(operands[0]) in stack_regs \
                and _family(operands[1]):
            f = _family(operands[1])
            stack_regs[f] = stack_regs[_family(operands[0])]
            written.add(f)
            zero.discard(f)
            continue
        ws = _writes(op, operands)
        if ws is None:
            ws = set(_X86_CALL_WRITES)
        if (op.startswith("mov") and len(operands) == 2 and operands[0] == "$0"):
            f = _family(operands[1])
            if f:
                written.add(f)
                zero.add(f)
                stack_regs.pop(f, None)
                continue
        for f in ws:
            written.add(f)
            zero.discard(f)
            if f != "sp":
                stack_regs.pop(f, None)
        if operands:
            v = _X86_VECTOR.fullmatch(operands[-1])
            if v and not _READ_ONLY.fullmatch(op):
                written.add(int(v[2]))
                zero.discard(int(v[2]))
    return findings + _ranges(dirty)


_A64_VREG = re.compile(r"([qdsbhv])(\d+)(?:\.\w+)?")
_A64_REG_SIZE = {"x": 8, "w": 4, "q": 16, "d": 8, "s": 4, "h": 2, "b": 1}


def _a64_reg(operand):
    """(family, size) of a register operand: `x5`/`w5` as `x5`, a vector
    register as `v5`, the zero register as `zr`."""
    o = operand.strip().lower()
    if o in {"xzr", "wzr"}:
        return "zr", 8 if o == "xzr" else 4
    f = _a64_family(o)
    if f:
        return f, 8 if o.startswith("x") or o in {"sp", "fp", "lr"} else 4
    m = _A64_VREG.fullmatch(o)
    if m:
        return f"v{m[2]}", _A64_REG_SIZE.get(m[1], 16)
    return None, None


def _a64_residue(lines):
    findings = []
    delta = 0
    written = set()
    zero = {"zr"}
    stack_regs = {"sp": 0}
    dirty = {}
    for line in instructions_of(lines):
        op, operands = _a64(line)
        text = line.strip()
        if op in {"ret", "b"} or _A64_CONDITIONAL.fullmatch(op) or op in {
                "cbz", "cbnz", "tbz", "tbnz"}:
            continue
        if op in {"sub", "add"} and len(operands) == 3 and operands[0] == "sp" \
                and operands[1] == "sp" and _A64_IMM.fullmatch(operands[2]):
            n = int(operands[2][1:], 0)
            delta += n if op == "sub" else -n
            stack_regs["sp"] = -delta
            continue
        if op in {"bl", "blr"}:
            if any(f"x{k}" in stack_regs for k in range(8)):
                findings.append(f"stack address passed to a call: {text}")
            for f in _A64_CALL_WRITES | {f"v{k}" for k in range(32)
                                         if not 8 <= k < 16}:
                written.add(f)
                zero.discard(f)
                stack_regs.pop(f, None)
            continue
        if op in _A64_STORES or op in _A64_LOADS:
            mem = next((k for k, o in enumerate(operands) if o.startswith("[")), None)
            if mem is None:
                findings.append(f"memory access not read: {text}")
                continue
            inner = operands[mem][1:].rstrip("!").rstrip("]")
            parts = [p.strip() for p in inner.split(",")]
            base = _a64_family(parts[0])
            off = int(parts[1][1:], 0) if len(parts) > 1 and _A64_IMM.fullmatch(parts[1]) else 0
            indexed = len(parts) > 1 and not _A64_IMM.fullmatch(parts[1])
            pre = operands[mem].endswith("!")
            post = int(operands[mem + 1][1:], 0) if mem + 1 < len(operands) else 0
            regs = operands[:mem]
            if base in stack_regs:
                at = stack_regs[base] + (off if not pre else 0)
                if pre:
                    stack_regs[base] += off
                    if base == "sp":
                        delta = -stack_regs["sp"]
                    at = stack_regs[base]
                if op in _A64_STORES:
                    if indexed:
                        findings.append(f"indexed store into the stack: {text}")
                    else:
                        size = {"strb": 1, "sturb": 1, "stlrb": 1, "strh": 2, "sturh": 2,
                                "stlrh": 2}.get(op)
                        for r in regs:
                            fam, rsize = _a64_reg(r)
                            n = size or rsize or 8
                            exempt = (fam in _A64_CALLEE_SAVED and fam not in written) \
                                or fam in stack_regs
                            if fam in zero:
                                for b in range(at, at + n):
                                    dirty.pop(b, None)
                            elif not exempt:
                                for b in range(at, at + n):
                                    dirty[b] = text
                            at += n
                if post:
                    stack_regs[base] += post
                    if base == "sp":
                        delta = -stack_regs["sp"]
            if op in _A64_LOADS:
                for r in regs:
                    fam, _ = _a64_reg(r.strip("{}"))
                    if fam:
                        written.add(fam)
                        zero.discard(fam)
                        stack_regs.pop(fam, None)
            continue
        # Register effects.
        if not operands:
            continue
        fam, _ = _a64_reg(operands[0])
        if op in _A64_FLAGS_ONLY or fam is None:
            continue
        if fam == "sp":
            findings.append(f"stack pointer not followed: {text}")
            return findings
        written.add(fam)
        stack_regs.pop(fam, None)
        zero.discard(fam)
        if op == "mov" and len(operands) == 2:
            src, _ = _a64_reg(operands[1])
            if src in stack_regs:
                stack_regs[fam] = stack_regs[src]
            elif src in zero or operands[1] in {"#0", "#0x0"}:
                zero.add(fam)
        elif op in {"add", "sub"} and len(operands) == 3 and _a64_family(operands[1]) in stack_regs \
                and _A64_IMM.fullmatch(operands[2]):
            n = int(operands[2][1:], 0)
            stack_regs[fam] = stack_regs[_a64_family(operands[1])] + (n if op == "add" else -n)
        elif op == "movi" and len(operands) >= 2 and operands[1] in {"#0", "#0x0"}:
            zero.add(fam)
        elif op == "eor" and len(operands) == 3 and operands[1] == operands[2]:
            zero.add(fam)
    return findings + _ranges(dirty)


def _ranges(dirty):
    """Contiguous runs of uncleared bytes, each with its last store."""
    out = []
    for b in sorted(dirty):
        if out and out[-1][1] == b and out[-1][2] == dirty[b]:
            out[-1][1] = b + 1
        else:
            out.append([b, b + 1, dirty[b]])
    return [f"bytes {lo} to {hi - 1} from the stack pointer at entry left by: {store}"
            for lo, hi, store in out]


def stack_residue(lines, target):
    """Findings for stores into a function's own stack frame that are not
    cleared before it returns; see STACK_CLEAN."""
    if target.startswith("x86_64"):
        return _x86_residue(lines)
    if target.startswith("aarch64"):
        return _a64_residue(lines)
    return []


def stack_failures(assembly, target):
    """A finding for each STACK_CLEAN probe, or function it calls, that
    leaves a nonzero store in its frame."""
    if not target.startswith(("x86_64", "aarch64")):
        return []
    symbols = symbols_for(target)
    functions = bodies(assembly, symbols)
    failures = []
    # A probe this target does not build (the x86-64-only scans on aarch64)
    # is skipped here; a required one that is missing fails elsewhere.
    for probe in (p for p in STACK_CLEAN if p in symbols):
        seen = {probe}
        todo = [probe]
        while todo:
            name = todo.pop()
            for finding in stack_residue(functions[name], target):
                where = probe if name == probe else f"{probe} -> {name}"
                failures.append(f"{where}: {finding}")
            for line in functions[name]:
                callee = called(line, target, functions)
                if callee is not None and callee not in seen:
                    seen.add(callee)
                    todo.append(callee)
    return failures


def over_ceiling(target, excused):
    """A failure for each rule that excused more than it was reviewed for: per
    rule on the 32-bit targets, per probe and rule on x86-64 and aarch64."""
    if target.startswith(("x86_64", "aarch64")):
        table, name = ((X86_EXCUSE_CEILINGS, "X86_EXCUSE_CEILINGS") if target.startswith("x86_64")
                       else (AARCH64_EXCUSE_CEILINGS, "AARCH64_EXCUSE_CEILINGS"))
        failures = []
        for (probe, rule), count in sorted(excused.items()):
            ceiling = table.get(probe, {}).get(rule, 0)
            if count > ceiling:
                failures.append(
                    f"{probe}: {count} findings excused as {rule}, more than the {ceiling} "
                    f"reviewed; read them and update {name} and docs/CONSTANT_TIME.md")
        return failures
    ceilings = EXCUSE_CEILINGS.get(target, {})
    return [f"{count} findings excused as {rule}, more than the {ceilings.get(rule, 0)} "
            "reviewed; read them and update EXCUSE_CEILINGS and docs/CONSTANT_TIME.md"
            for rule, count in sorted(excused.items()) if count > ceilings.get(rule, 0)]


# Mach-O's assembler-local and linker-private labels begin with `L` and `l`
# (`LBB0_1`, `Lfunc_begin0`, `lCPI0_0`), where ELF's begin with `.L`. Only the
# names the file defines as labels are renamed, so `lsl`, `ldr` and the rest
# are never mistaken for one.
_MACHO_LOCAL_LABEL = re.compile(r"([Ll][\w$.]*):")
_MACHO_NAME = re.compile(r"(?<![\w.$])([Ll][\w$.]*)")
# Linker-optimisation-hint labels: never a branch target, and left in they
# would split basic blocks the ELF output does not split.
_MACHO_LOH = re.compile(r"^\s*Lloh\d+:\s*$")


def macho_to_elf(assembly):
    """Apple's Mach-O assembly in the shape the rest of this file reads.

    The instructions are untouched; what changes is spelling. Symbols lose the
    leading underscore Mach-O adds (`_ct_reduce_q` is the probe
    `ct_reduce_q`, `__RNv...` the Rust symbol `_RNv...`), local labels gain
    ELF's dot, `;` comments become `//`, and since Mach-O has no `.type` or
    `.size`, each function -- a label followed by `.cfi_startproc` -- gets a
    `.type` before it and a `.size` at its `.cfi_endproc`. A function without
    CFI would get neither, and a probe in one fails as missing: closed, not
    open. The NEON arrangement syntax is fixed at compile time instead, by
    `-aarch64-neon-syntax=generic` in `build_probe`.
    """
    lines = []
    for line in assembly.splitlines():
        if _MACHO_LOH.match(line):
            continue
        code, sep, comment = line.partition(";")
        lines.append(code.rstrip() + ("\t// " + comment.strip() if sep else ""))
    local = {m[1] for line in lines if (m := _MACHO_LOCAL_LABEL.fullmatch(line.strip()))}
    renamed = {name: ".L" + name[1:] for name in local}
    if len(set(renamed.values())) != len(renamed):
        # `Lx` and `lx` would both become `.Lx`: refuse, rather than merge
        # two labels into one.
        raise ValueError("Mach-O labels differing only in the case of their prefix")
    lines = [_MACHO_NAME.sub(lambda m: renamed.get(m[1], m[1]), line) for line in lines]
    defined = {m[1] for line in lines
               if (m := re.fullmatch(r"(_[\w$.]+):", line.strip()))}

    def unmangle(text):
        # The target of a call or jump loses its underscore whether or not
        # it is defined here (`bl _memcpy` reads as ELF's `bl memcpy`);
        # anything else only if it is a symbol this file defines.
        call = re.match(r"(\s*(?:bl|b)\s+)_(\S+)$", text)
        if call:
            return call[1] + call[2]
        return re.sub(r"(?<![\w.$])(_[\w$.]+)",
                      lambda m: m[1][1:] if m[1] in defined else m[1], text)

    lines = [unmangle(line) for line in lines]
    out, current = [], None
    for k, line in enumerate(lines):
        text = line.strip()
        label = re.fullmatch(r"([^\s:.][^\s:]*):", text)
        if label and current is None:
            # Past blank lines and local labels (`Lfunc_begin0:`, which ELF
            # has in the same place).
            j = k + 1
            while j < len(lines) and (not lines[j].strip()
                                      or re.fullmatch(r"\.L[^\s:]*:", lines[j].strip())):
                j += 1
            if j < len(lines) and lines[j].strip() == ".cfi_startproc":
                current = label[1]
                out.append(f"\t.type\t{current},@function")
        if text == ".cfi_endproc" and current is not None:
            out.append(f"\t.size\t{current}, .Lfunc_end-{current}")
            current = None
        out.append(line)
    return "\n".join(out) + "\n"


def build_root():
    """Where the harness is built: under CARGO_TARGET_DIR, as everything
    scripts/check.sh runs is, or the repository's own target/. Made
    absolute: check.sh sets a relative `target` when none is given, and rustc,
    which cargo starts in another directory, would resolve `--emit` against
    that one instead."""
    return Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target").resolve() / "ct-audit"


# Further builds of a target with a target feature on for the whole build, so
# that code behind `cfg(target_feature = ...)` is compiled; each is read only
# for the probes named, by the branch rules and X86_WIPED_ALL. ic-core's
# vector-register clear declares zmm16-31 and k1-k7 clobbered only where
# AVX-512F is on for the build (`cfg(target_feature = "avx512f")`), and
# writes them undeclared otherwise; the default build compiles the second
# form, this one the first. Built in their own directory, so that the two
# sets of flags do not rebuild each other's dependencies, and written to
# probes/<target>+<feature>.s.
FEATURE_BUILDS = {
    ("x86_64-unknown-linux-gnu", ("avx512f",)): ("ct_vregs_wipe",),
    # BMI2 and ADX on, so that `has_adx` is a constant `true` and the field,
    # the point formulas and P-384's multiplication compile as an ADX CPU runs
    # them; X86_ADX_BUILD is read here and nowhere else.
    ("x86_64-unknown-linux-gnu", ("bmi2", "adx")): X86_ADX_BUILD,
}


# Targets whose probe text is printed by the toolchain's own llc from the
# bitcode of the module the object was compiled from, and whose object is then
# read again under the same rules once disassembled (docs/CONSTANT_TIME.md,
# "The object code"). Asked for assembly and an object together, rustc prints
# the assembly from a clone of the module, and the clone loses LLVM's use-list
# order, which Loop Strength Reduction reads: rustc 1.100 printed, for eight
# probes, text that was not the code it wrote to the object
# (rust-lang/rust#168026). Asked for bitcode and an object, it clones nothing,
# and -preserve-bc-uselistorder keeps the order in the bitcode. What ships is
# the object, so a probe whose text is not its object's code fails.
#
# Each maps to what rustc's target specification sets on the target machine
# that llc does not read from the bitcode: the CPU and the relocation model.
# The target features are on every function in the bitcode already; a
# feature build's are passed again, as rustc passes them to its target
# machine. A wrong entry here is not silent: its text is not the object's.
OBJECT_TARGETS = {
    "x86_64-unknown-linux-gnu": ("x86-64", "pic"),
    "x86_64-linux-android": ("x86-64", "pic"),
}


def rustc_llvm():
    """The LLVM version and Rust release of the compiler that answers in the
    harness directory, from `rustc -vV`."""
    out = subprocess.run(["rustc", "-vV"], check=True, cwd=HARNESS,
                         stdout=subprocess.PIPE, text=True).stdout
    llvm = re.search(r"^LLVM version: (\S+)$", out, re.MULTILINE)
    release = re.search(r"^release: (\S+)$", out, re.MULTILINE)
    if not llvm or not release:
        raise ValueError("rustc -vV names no LLVM version or release")
    return llvm[1], release[1]


def check_llc(version_text, llvm, release):
    """Refuse an llc that is not the one built with this rustc: the same LLVM
    version and the same Rust release (`LLVM version 23.1.5-rust-1.100.0-`),
    so neither an upstream llc of the same version nor another release's,
    whose code generation may differ, prints the text."""
    want = f"LLVM version {llvm}-rust-{release}-"
    if not any(line.strip().startswith(want) for line in version_text.splitlines()):
        raise ValueError(f"llc is not the one built with rustc {release} (LLVM {llvm}): "
                         "the probe text would come from another compiler")


@functools.lru_cache(maxsize=None)
def llc_tool():
    """The llc in the sysroot of the pinned rustc (rustup's llvm-tools), its
    version checked against that rustc's. Fails closed without it."""
    sysroot = Path(subprocess.run(["rustc", "--print", "sysroot"], check=True, cwd=HARNESS,
                                  stdout=subprocess.PIPE, text=True).stdout.strip())
    tools = sorted(p for p in (sysroot / "lib/rustlib").glob("*/bin/*") if p.stem == "llc")
    if not tools:
        raise ValueError("llc not found in the pinned toolchain "
                         "(`rustup component add llvm-tools`)")
    version = subprocess.run([str(tools[0]), "--version"], check=True, cwd=HARNESS,
                             stdout=subprocess.PIPE, text=True).stdout
    check_llc(version, *rustc_llvm())
    return str(tools[0])


def llc_command(llc, target, features, bitcode, output):
    """llc printing the text of `bitcode` with the target machine rustc made
    for it: optimisation level 3 (the harness's release profile), the
    target's CPU and relocation model, a feature build's features, and what
    rustc always sets on ELF targets (function and data sections; a trap for
    `unreachable` but not after a call that does not return). No asm comments,
    as rustc prints none; GNU syntax, which is what this file reads."""
    cpu, relocation = OBJECT_TARGETS[target]
    return [llc, "-O3", f"-mcpu={cpu}", f"-relocation-model={relocation}",
            *([f"-mattr={','.join(f'+{f}' for f in features)}"] if features else []),
            "-function-sections", "-data-sections", "-trap-unreachable",
            "-no-trap-after-noreturn", "-asm-verbose=false",
            str(bitcode), "-o", str(output)]


def probe_object(target, features=None):
    """The object file build_probe wrote for `target`, from the same compile
    as its assembly."""
    name = target if features is None else f"{target}+{'+'.join(features)}"
    return build_root() / "probes" / f"{name}.o"


def build_probe(target, features=None):
    # A fresh explicit output forces Cargo to rebuild the harness and avoids
    # selecting a stale assembly file left by a prior dependency version.
    output_dir = build_root() / "probes"
    output_dir.mkdir(parents=True, exist_ok=True)
    feature = None if features is None else "+".join(features)
    name = target if feature is None else f"{target}+{feature}"
    output = output_dir / f"{name}-{uuid.uuid4().hex}.s"
    obj = output.with_suffix(".o") if target in OBJECT_TARGETS else None
    bitcode = output.with_suffix(".bc") if obj is not None else None
    target_dir = build_root() if feature is None else build_root() / feature
    extra = {}
    if feature is not None:
        # The flag must reach every crate, not only the harness: `cfg` is
        # decided where each crate is compiled. CARGO_ENCODED_RUSTFLAGS takes
        # precedence over RUSTFLAGS and every configured rustflags, so the
        # build's flags are exactly these.
        flags = "-Ctarget-feature=" + ",".join(f"+{f}" for f in features)
        extra["env"] = {**os.environ, "CARGO_ENCODED_RUSTFLAGS": flags}
    apple = "-apple-" in target
    # On Apple targets LLVM prints NEON in Apple's syntax (`add.2d v0, v1,
    # v0`) unless asked for the generic one this file reads. Printing only:
    # the code generated is the same.
    syntax = ["-C", "llvm-args=-aarch64-neon-syntax=generic"] if apple else []
    # An object target asks for no assembly, so that rustc clones nothing,
    # and llc prints the text from the bitcode below.
    emits = ([f"--emit=obj={obj}", f"--emit=llvm-bc={bitcode}",
              "-C", "llvm-args=-preserve-bc-uselistorder"]
             if obj is not None else [f"--emit=asm={output}"])
    subprocess.run([
        "cargo", "rustc", "--manifest-path", str(HARNESS / "Cargo.toml"),
        "--release", "--target", target, "--target-dir", str(target_dir),
        "--", *emits, *syntax,
    ], cwd=HARNESS, check=True, **extra)
    if obj is not None:
        if not obj.is_file():
            raise ValueError(f"{target}: compiler did not produce the requested object")
        if not bitcode.is_file():
            raise ValueError(f"{target}: compiler did not produce the requested bitcode")
        subprocess.run(llc_command(llc_tool(), target, features, bitcode, output),
                       cwd=HARNESS, check=True)
        obj.replace(output_dir / f"{name}.o")
        bitcode.replace(output_dir / f"{name}.bc")
    if not output.is_file():
        raise ValueError(f"{target}: compiler did not produce the requested assembly")
    assembly = output.read_text(encoding="utf-8")
    output.replace(output_dir / f"{name}.s")
    if apple:
        # The compiler's own text stays in <target>.s, for reading findings
        # against; this is what is inspected.
        assembly = macho_to_elf(assembly)
        (output_dir / f"{target}.elf.s").write_text(assembly, encoding="utf-8")
    return assembly


def pinned_channel():
    """The `channel` of the harness's rust-toolchain.toml."""
    text = (HARNESS / "rust-toolchain.toml").read_text(encoding="utf-8")
    found = re.findall(r'^channel\s*=\s*"([^"]+)"\s*$', text, re.MULTILINE)
    if len(found) != 1:
        raise ValueError("scripts/ct-audit/rust-toolchain.toml: expected one `channel`")
    return found[0]


def check_compiler(version, channel):
    """Refuse a compiler other than the pinned one. `version` is `rustc -V`'s
    line. rustup reads the pin only from the working directory, and
    RUSTUP_TOOLCHAIN or a rustc not managed by rustup ignores it, so the
    compiler that actually answers is checked rather than assumed."""
    if not re.fullmatch(r"\d+\.\d+\.\d+", channel):
        raise ValueError(f"scripts/ct-audit/rust-toolchain.toml: channel {channel!r} "
                         "is not an exact release")
    if version.split()[:2] != ["rustc", channel]:
        raise ValueError(f"the probe build is pinned to rustc {channel} "
                         f"(scripts/ct-audit/rust-toolchain.toml), but got: {version}")


def disassemble(path):
    """llvm-objdump's disassembly of an object, with its relocations, from the
    pinned toolchain. Fails closed without llvm-objdump."""
    sysroot = Path(subprocess.run(["rustc", "--print", "sysroot"], check=True, cwd=HARNESS,
                                  capture_output=True, text=True).stdout.strip())
    tools = sorted((sysroot / "lib/rustlib").glob("*/bin/llvm-objdump*"))
    if not tools:
        raise ValueError(f"cannot read {path.name}: llvm-objdump not found "
                         "(rustup component add llvm-tools)")
    return subprocess.run([str(tools[0]), "-dr", "--no-show-raw-insn", str(path)],
                          check=True, capture_output=True, text=True).stdout


_X86_WIDTH = {"b": 8, "w": 16, "l": 32, "q": 64}
# Padding between and inside functions, which the text writes as `.p2align`.
_X86_PAD = re.compile(r"(?:nop[wlq]?|data16|int3|cs)$")


def _x86_signed(value, bits):
    value %= 1 << 64
    if bits < 64 and 1 << (bits - 1) <= value < 1 << bits:
        return value - (1 << bits)
    return value - (1 << 64) if value >= 1 << 63 else value


def _x86_decimal(op, operands):
    """Hexadecimal immediates and displacements as signed decimal, the way
    the text prints most of them: `$0xffffffffffffffff` is `$-1`."""
    bits = _X86_WIDTH.get(op[-1], 64) if re.fullmatch(r"[a-z]+[bwlq]", op) else 64
    operands = re.sub(r"\$(-?)0x([0-9a-f]+)", lambda m: "$" + str(
        _x86_signed(int(m[2], 16) * (-1 if m[1] else 1), bits)), operands)
    return re.sub(r"(?<![\w$])(-?)0x([0-9a-f]+)(?=\()",
                  lambda m: str(int(m[2], 16) * (-1 if m[1] else 1)), operands)


def object_assembly(disassembly):
    """llvm-objdump's x86-64 disassembly of the probe object, written in the
    shape of the compiler's assembly, so that everything that reads the text
    reads it: a `.type` and `.size` round each function, a `.Lobj` label
    stands at each branch target, a call or jump that a relocation completes
    names its symbol, and a RIP-relative operand names what it is relocated
    against, an indirect `callq *(%rip)` included. One section per function
    means a call to a local function is relocated against `.text.<name>`,
    which is that function.

    Fails closed: a branch to an address that is not an instruction of its
    function raises. Comments are dropped, and with them the `#APP` markers
    round inline assembly, which the text alone has; see `code_differs`.
    """
    functions, current = [], None
    for line in disassembly.splitlines():
        head = re.fullmatch(r"[0-9a-f]+ <(.+)>:", line.strip())
        if head:
            current = (head[1], [])
            functions.append(current)
            continue
        if current is None:
            continue
        reloc = re.match(r"\s*[0-9a-f]+:\s+(R_X86_64_\w+)\s+(\S+)", line)
        if reloc:
            if not current[1]:
                raise ValueError(f"{current[0]}: a relocation before any instruction")
            symbol = re.sub(r"[+-]0x[0-9a-f]+$", "", reloc[2])
            current[1][-1][3] = (reloc[1], symbol.removeprefix(".text."))
            continue
        ins = re.match(r"\s*([0-9a-f]+):\s+(\S+)[ \t]*(.*)$", line)
        if ins:
            operands = re.split(r"\s+# ", ins[3], maxsplit=1)[0].strip()
            current[1].append([int(ins[1], 16), ins[2], operands, None])
    out = []
    for n, (name, ins) in enumerate(functions):
        kept = [i for i in ins if not _X86_PAD.match(i[1])]
        addresses = [i[0] for i in kept]
        starts = {i[0] for i in ins}
        targets, lines = {}, []
        for addr, op, operands, reloc in kept:
            if op.startswith(("j", "call")) and not operands.startswith("*"):
                # An indirect call or jump keeps its operand, through the
                # branch below: rewriting `callq *(%rip)` to the symbol its
                # relocation names would make a direct call of it, which is a
                # different instruction, and `called` and `forbidden` read the
                # two differently.
                if reloc:
                    operands = reloc[1]
                elif (t := re.fullmatch(r"0x([0-9a-f]+) <[^>]*>", operands)):
                    at = int(t[1], 16)
                    # A target in padding is the next instruction.
                    to = next((a for a in addresses if a >= at), None)
                    if to is None or at not in starts:
                        raise ValueError(f"{name}: branch to {at:#x}, not an instruction")
                    targets[to] = f".Lobj{n}_{to:x}"
                    operands = targets[to]
            else:
                if reloc and "(%rip)" in operands:
                    symbol = reloc[1] + ("@GOTPCREL" if reloc[0] == "R_X86_64_GOTPCREL" else "")
                    operands = re.sub(r"(?:-?0x[0-9a-f]+)?\(%rip\)", symbol + "(%rip)", operands)
                operands = _x86_decimal(op, operands)
            lines.append((addr, f"\t{op}\t{operands}" if operands else f"\t{op}"))
        out += [f"\t.type\t{name},@function", f"{name}:"]
        for addr, text in lines:
            if addr in targets:
                out.append(f"{targets[addr]}:")
            out.append(text)
        out.append(f"\t.size\t{name}, .Lfunc_end-{name}")
    return "\n".join(out) + "\n"


def _x86_shape(lines):
    """A function's instructions with what may print differently for the
    same code made equal: labels as instruction positions, numbers as the
    bit pattern of their operand's width, RIP-relative operands, padding,
    comments and `@PLT`."""
    ins, labels = [], {}
    for line in lines:
        text = re.split(r"\s+#", line.strip(), maxsplit=1)[0].strip()
        if (label := re.fullmatch(r"(\.L[\w$.]+):", text)):
            labels[label[1]] = len(ins)
        elif text and not text.startswith((".", "#")) and not text.endswith(":"):
            op, _, operands = text.partition("\t") if "\t" in text else text.partition(" ")
            if not _X86_PAD.match(op.strip()):
                ins.append([op.strip(), operands.strip().removesuffix("@PLT")])
    for x in ins:
        if x[1] in labels:
            x[1] = f"@{labels[x[1]]}"
            continue
        operands = re.sub(r"[^\s,()]*\(%rip\)", "RIP", x[1])
        bits = _X86_WIDTH.get(x[0][-1], 64) if re.fullmatch(r"[a-z]+[bwlq]", x[0]) else 64
        operands = re.sub(r"\$(-?\d+)", lambda m: "$" + str(int(m[1]) % (1 << bits)), operands)
        operands = re.sub(r"(?<![\w$%])(-?\d+)(?=\()",
                          lambda m: str(int(m[1]) % (1 << 64)), operands)
        x[1] = re.sub(r"\s+", "", operands)
    return [tuple(x) for x in ins]


def code_differs(text, rebuilt, names):
    """The names whose instructions in `rebuilt` (object_assembly) are not
    those of the compiler's text. Where they agree, what was read from the
    text, the `#APP` markers included, was read from the object."""
    a, b = bodies(text, names), bodies(rebuilt, names)
    return sorted(n for n in names if _x86_shape(a[n]) != _x86_shape(b[n]))


def object_failures(assembly, target, excused, features=None, only=None):
    """The rules read again on the object build_probe wrote with `assembly`,
    and every probe whose object code is not that text's. The text is llc's
    print of the object's own bitcode, so a difference means the text read
    is not the code that ships: the target machine given to llc is not
    rustc's, or LLVM printed a module other than the one it compiled. Either
    way nothing read from that text holds for the object, the wipe rules
    least of all, since they read `#APP` markers object code has not got."""
    rebuilt = object_assembly(disassemble(probe_object(target, features)))
    found = inspect(rebuilt, target, excused, only=only) + over_ceiling(target, excused)
    if only is None:
        found += stack_failures(rebuilt, target)
    names = tuple(only) if only is not None else symbols_for(target)
    differ = code_differs(assembly, rebuilt, names)
    found += [f"{probe}: the object code is not the text llc printed from its bitcode"
              for probe in differ]
    return found, differ


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, action="append")
    args = parser.parse_args()
    # First, so that a recording of this output says which compiler it read.
    # rustup's own message, such as a toolchain not installed, goes to stderr.
    version = subprocess.run(["rustc", "--version"], check=True, cwd=HARNESS,
                             stdout=subprocess.PIPE, text=True).stdout.strip()
    print(f"probe build: {version} (scripts/ct-audit/rust-toolchain.toml)", flush=True)
    check_compiler(version, pinned_channel())
    if any(t in OBJECT_TARGETS for t in args.target or TARGETS):
        print(f"probe text on {', '.join(OBJECT_TARGETS)}: {llc_tool()} on the object's "
              "bitcode", flush=True)
    failures = []
    for target in args.target or TARGETS:
        excused = collections.Counter()
        assembly = build_probe(target)
        found = (inspect(assembly, target, excused) + over_ceiling(target, excused)
                 + wipe_failures(assembly, target) + full_clear_failures(assembly, target)
                 + stack_failures(assembly, target))
        failures.extend(f"{target}: {finding}" for finding in found)
        if target in OBJECT_TARGETS:
            excused_obj = collections.Counter()
            found_obj, differ = object_failures(assembly, target, excused_obj)
            failures.extend(f"{target} object: {finding}" for finding in found_obj)
            print(f"{target} object code: {len(symbols_for(target))} probes, "
                  f"{len(found_obj)} failures; {len(differ)} not the text's code"
                  + (f" ({', '.join(differ)})" if differ else ""), flush=True)
        wiped = (f", {len(X86_WIPED) + len(X86_WIPED_ALL)} checked for cleared vector registers"
                 if target.startswith("x86_64") else "")
        print(f"{target}: {len(symbols_for(target))} probes{wiped}, {len(found)} failures"
              + ("; excused by rule: " + ", ".join(
                  f"{' '.join(rule) if isinstance(rule, tuple) else rule} {count}"
                  for rule, count in sorted(excused.items()))
                 if excused else ""), flush=True)
        for (build_target, features), probes in FEATURE_BUILDS.items():
            if build_target != target:
                continue
            feature = "+".join(features)
            excused = collections.Counter()
            assembly = build_probe(target, features)
            found = (inspect(assembly, target, excused, only=probes)
                     + over_ceiling(target, excused)
                     + full_clear_failures(assembly, target, only=probes))
            failures.extend(f"{target}+{feature}: {finding}" for finding in found)
            if target in OBJECT_TARGETS:
                excused_obj = collections.Counter()
                found_obj, differ = object_failures(assembly, target, excused_obj,
                                                    features, only=probes)
                failures.extend(f"{target}+{feature} object: {finding}" for finding in found_obj)
                print(f"{target}+{feature} object code: {len(probes)} probes, "
                      f"{len(found_obj)} failures; {len(differ)} not the text's code"
                      + (f" ({', '.join(differ)})" if differ else ""), flush=True)
            print(f"{target}+{feature}: {len(probes)} probes, {len(found)} failures"
                  + ("; excused by rule: " + ", ".join(
                      f"{' '.join(rule) if isinstance(rule, tuple) else rule} {count}"
                      for rule, count in sorted(excused.items()))
                     if excused else ""), flush=True)
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("Compiled-code probes passed; this does not cover entire algorithms.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
