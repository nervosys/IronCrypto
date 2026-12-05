/*
 * ironcrypto_ffi.h -- the C ABI of IronCrypto's ic-ffi crate.
 *
 * Written by hand, not generated. crates/ic-ffi/tests/header.rs parses this
 * file and fails if a function, a parameter type, a constant or a value here
 * disagrees with crates/ic-ffi/src/lib.rs.
 *
 * Link libironcrypto_ffi.a (static) or libironcrypto_ffi.so / .dylib.
 *
 * Rules every function follows:
 *   - Buffers are the caller's, each a pointer and an explicit length. A
 *     length other than the one required is refused with IC_ERR_LENGTH
 *     before anything is computed. Nothing is allocated across the boundary.
 *   - Every fallible call returns int32_t: IC_OK, or a negative IC_ERR_*.
 *     A verification returns IC_OK only for a signature that verifies; treat
 *     every other value as rejection.
 *   - A null pointer is refused with IC_ERR_NULL. A message or context may
 *     be null when its length is zero.
 *   - An output may not overlap an input or another output: IC_ERR_OVERLAP.
 *   - An output that would have held a secret, or a signature, is zeroed
 *     when the call fails. Secrets held inside a call are wiped before it
 *     returns.
 *   - No call panics across the boundary, and none blocks except on the
 *     operating system's entropy source.
 *   - Every function is safe to call from any thread.
 *
 * Keys: an ML-DSA-87 key is its 32-byte seed; a P-384 key is its 48-byte
 * big-endian scalar. Store both in the platform keystore (Android Keystore
 * wrapping, or the iOS Keychain with
 * kSecAttrAccessibleWhenUnlockedThisDeviceOnly), never in plain app storage.
 *
 * Deploy ML-DSA-87 beside ECDSA P-384, requiring both: use
 * ic_mldsa87_p384_sign and ic_mldsa87_p384_verify. The single-algorithm
 * calls are for protocols that carry the two signatures separately.
 *
 * This library holds no CMVP certificate and claims no validation.
 */
#ifndef IRONCRYPTO_FFI_H
#define IRONCRYPTO_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Status codes -------------------------------------------------------- */

#define IC_OK 0
#define IC_ERR_NULL (-1)         /* a required pointer was null */
#define IC_ERR_LENGTH (-2)       /* a buffer was not the required length */
#define IC_ERR_INVALID (-3)      /* bad scalar, malformed key, context > 255, unknown flag */
#define IC_ERR_VERIFY (-4)       /* the signature did not verify */
#define IC_ERR_RANDOM (-5)       /* the OS entropy source failed, or there is none */
#define IC_ERR_UNSUPPORTED (-6)  /* not in this build */
#define IC_ERR_MODULE (-7)       /* the module is in its error state */
#define IC_ERR_REFUSED (-8)      /* the module's policy refuses the operation */
#define IC_ERR_OVERLAP (-9)      /* an output overlaps another argument */
#define IC_ERR_INTERNAL (-10)    /* a library bug */
#define IC_ERR_PANIC (-11)       /* a library bug, caught at the boundary */

/* ---- Signing flags ------------------------------------------------------- */

#define IC_SIGN_HEDGED 0         /* fresh randomness from the OS: the default */
#define IC_SIGN_DETERMINISTIC 1  /* ML-DSA with zero randomness, deliberately */

/* ---- Capability bits, from ic_ffi_capabilities --------------------------- */

#define IC_CAP_MLDSA87 1
#define IC_CAP_ECDSA_P384 2
#define IC_CAP_MLDSA87_P384_PAIR 4
#define IC_CAP_COMPOSITE_MLDSA87_P384 8  /* absent from an approved-only build */
#define IC_CAP_OS_RANDOM 16              /* absent without std */
#define IC_CAP_JNI 32
#define IC_CAP_APPROVED_ONLY 64

/* ---- Sizes, in bytes ----------------------------------------------------- */

#define IC_FFI_ABI_VERSION 1
#define IC_SEED_LEN 32
#define IC_MLDSA87_SEED_LEN 32
#define IC_MLDSA87_PUBLIC_KEY_LEN 2592
#define IC_MLDSA87_SECRET_KEY_LEN 4896
#define IC_MLDSA87_SIGNATURE_LEN 4627
#define IC_MAX_CONTEXT_LEN 255
#define IC_P384_SCALAR_LEN 48
#define IC_P384_PUBLIC_KEY_LEN 97             /* SEC1 uncompressed */
#define IC_P384_PUBLIC_KEY_COMPRESSED_LEN 49  /* SEC1 compressed */
#define IC_P384_SIGNATURE_LEN 96              /* r || s, as JOSE ES384 */
#define IC_COMPOSITE_PRIVATE_KEY_LEN 96
#define IC_COMPOSITE_PUBLIC_KEY_LEN 2689
#define IC_COMPOSITE_MAX_SIGNATURE_LEN 4731

/* ---- Version and capabilities -------------------------------------------- */

/* IC_FFI_ABI_VERSION of the library actually linked. */
uint32_t ic_ffi_abi_version(void);

/* The library version, such as "0.5.0". Static; do not free. */
const char *ic_ffi_version(void);

/* IC_CAP_* bits for this build. */
uint32_t ic_ffi_capabilities(void);

/* ---- Randomness ----------------------------------------------------------- */

/* A fresh IC_SEED_LEN-byte seed from the OS-seeded DRBG: an ML-DSA-87 key. */
int32_t ic_random_seed(uint8_t *out, size_t out_len);

/* ---- ML-DSA-87 (FIPS 204) ------------------------------------------------- */

/* The public key and FIPS 204 expanded secret key of a seed. */
int32_t ic_mldsa87_keypair(const uint8_t *seed, size_t seed_len,
                           uint8_t *pk, size_t pk_len,
                           uint8_t *sk, size_t sk_len);

/* The public key of a seed. */
int32_t ic_mldsa87_public_key(const uint8_t *seed, size_t seed_len,
                              uint8_t *pk, size_t pk_len);

/* Sign msg under ctx (at most IC_MAX_CONTEXT_LEN bytes; empty unless a
 * protocol sets one) with the key of seed. flags: IC_SIGN_HEDGED or
 * IC_SIGN_DETERMINISTIC. */
int32_t ic_mldsa87_sign(const uint8_t *seed, size_t seed_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len,
                        uint32_t flags,
                        uint8_t *sig, size_t sig_len);

/* As ic_mldsa87_sign, with the expanded secret key in place of the seed. */
int32_t ic_mldsa87_sign_expanded(const uint8_t *sk, size_t sk_len,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *ctx, size_t ctx_len,
                                 uint32_t flags,
                                 uint8_t *sig, size_t sig_len);

/* IC_OK only if sig verifies over msg under ctx. */
int32_t ic_mldsa87_verify(const uint8_t *pk, size_t pk_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *ctx, size_t ctx_len,
                          const uint8_t *sig, size_t sig_len);

/* ---- ECDSA P-384 with SHA-384 (FIPS 186-5, RFC 6979) --------------------- */

/* Draw a scalar in [1, n-1] from the OS-seeded DRBG, redrawing any other
 * value, and write it with its uncompressed public key. */
int32_t ic_p384_generate(uint8_t *scalar, size_t scalar_len,
                         uint8_t *pk, size_t pk_len);

/* The uncompressed public key of a scalar, or of 48 seed bytes taken as one.
 * Zero, or a value not below the group order, is IC_ERR_INVALID: draw again;
 * nothing is reduced modulo n. */
int32_t ic_p384_public_key(const uint8_t *scalar, size_t scalar_len,
                           uint8_t *pk, size_t pk_len);

/* The compressed public key of a scalar. */
int32_t ic_p384_public_key_compressed(const uint8_t *scalar, size_t scalar_len,
                                      uint8_t *pk, size_t pk_len);

/* Sign msg: RFC 6979 nonce, SHA-384, low-s. Writes r || s. */
int32_t ic_p384_sign(const uint8_t *scalar, size_t scalar_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t *sig, size_t sig_len);

/* IC_OK only if sig (r || s) verifies over msg; pk in either SEC1 form,
 * pk_len IC_P384_PUBLIC_KEY_LEN or IC_P384_PUBLIC_KEY_COMPRESSED_LEN. */
int32_t ic_p384_verify(const uint8_t *pk, size_t pk_len,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len);

/* ---- ML-DSA-87 and ECDSA P-384, side by side, both required --------------- */

/* Two independent signatures over msg: ML-DSA-87 under ctx, and ECDSA P-384
 * with SHA-384. Both or neither; on failure both outputs are zeroed. */
int32_t ic_mldsa87_p384_sign(const uint8_t *mldsa_seed, size_t mldsa_seed_len,
                             const uint8_t *p384_scalar, size_t p384_scalar_len,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *ctx, size_t ctx_len,
                             uint32_t flags,
                             uint8_t *mldsa_sig, size_t mldsa_sig_len,
                             uint8_t *p384_sig, size_t p384_sig_len);

/* IC_OK only if both verify. */
int32_t ic_mldsa87_p384_verify(const uint8_t *mldsa_pk, size_t mldsa_pk_len,
                               const uint8_t *p384_pk, size_t p384_pk_len,
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx, size_t ctx_len,
                               const uint8_t *mldsa_sig, size_t mldsa_sig_len,
                               const uint8_t *p384_sig, size_t p384_sig_len);

/* ---- Composite id-MLDSA87-ECDSA-P384-SHA512 (RFC 10073)
 * Published from draft-ietf-lamps-pq-composite-sigs-19, wire format unchanged.
 * Its component keys must
 * be generated for it and used nowhere else, so there is no call to build one
 * from existing keys. IC_ERR_UNSUPPORTED in an approved-only build. -------- */

/* A fresh composite key pair, both components from the OS-seeded DRBG. */
int32_t ic_composite_generate(uint8_t *sk, size_t sk_len,
                              uint8_t *pk, size_t pk_len);

/* The public key of a composite private key. */
int32_t ic_composite_public_key(const uint8_t *sk, size_t sk_len,
                                uint8_t *pk, size_t pk_len);

/* Sign msg under ctx. sig_cap must be at least
 * IC_COMPOSITE_MAX_SIGNATURE_LEN; the length written goes to *sig_written,
 * which is 0 on failure once the arguments have been accepted. */
int32_t ic_composite_sign(const uint8_t *sk, size_t sk_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *ctx, size_t ctx_len,
                          uint8_t *sig, size_t sig_cap,
                          size_t *sig_written);

/* IC_OK only if both halves verify. */
int32_t ic_composite_verify(const uint8_t *pk, size_t pk_len,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *ctx, size_t ctx_len,
                            const uint8_t *sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* IRONCRYPTO_FFI_H */
