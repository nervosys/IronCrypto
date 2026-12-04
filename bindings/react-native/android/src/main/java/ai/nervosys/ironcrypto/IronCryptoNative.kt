// UNBUILT, UNTESTED: no Android toolchain has compiled this file. See README.md.
//
// The native methods of libironcrypto_ffi.so, built from IronCrypto's ic-ffi
// crate with its `jni` feature. Each is declared by hand in
// crates/ic-ffi/src/jni.rs, and crates/ic-ffi/tests/header.rs fails if this
// list and that one disagree in a name or a type.
//
// Every call returns an IC_* status (0 is success; see IronCryptoStatus),
// except compositeSign, which returns the signature's length on success.
// Outputs are arrays the caller sizes; a failed call leaves them zeroed.
// No cryptography happens in Kotlin.
package ai.nervosys.ironcrypto

object IronCryptoNative {
    init {
        System.loadLibrary("ironcrypto_ffi")
    }

    @JvmStatic external fun abiVersion(): Int
    @JvmStatic external fun capabilities(): Int
    @JvmStatic external fun version(): String?

    @JvmStatic external fun randomSeed(out: ByteArray): Int

    @JvmStatic external fun mldsa87Keypair(seed: ByteArray, pk: ByteArray, sk: ByteArray): Int
    @JvmStatic external fun mldsa87PublicKey(seed: ByteArray, pk: ByteArray): Int
    @JvmStatic external fun mldsa87Sign(seed: ByteArray, msg: ByteArray, ctx: ByteArray, flags: Int, sig: ByteArray): Int
    @JvmStatic external fun mldsa87Verify(pk: ByteArray, msg: ByteArray, ctx: ByteArray, sig: ByteArray): Int

    @JvmStatic external fun p384Generate(scalar: ByteArray, pk: ByteArray): Int
    @JvmStatic external fun p384PublicKey(scalar: ByteArray, pk: ByteArray): Int
    @JvmStatic external fun p384PublicKeyCompressed(scalar: ByteArray, pk: ByteArray): Int
    @JvmStatic external fun p384Sign(scalar: ByteArray, msg: ByteArray, sig: ByteArray): Int
    @JvmStatic external fun p384Verify(pk: ByteArray, msg: ByteArray, sig: ByteArray): Int

    @JvmStatic external fun mldsa87P384Sign(
        seed: ByteArray,
        scalar: ByteArray,
        msg: ByteArray,
        ctx: ByteArray,
        flags: Int,
        mldsaSig: ByteArray,
        p384Sig: ByteArray,
    ): Int
    @JvmStatic external fun mldsa87P384Verify(
        mldsaPk: ByteArray,
        p384Pk: ByteArray,
        msg: ByteArray,
        ctx: ByteArray,
        mldsaSig: ByteArray,
        p384Sig: ByteArray,
    ): Int

    @JvmStatic external fun compositeGenerate(sk: ByteArray, pk: ByteArray): Int
    @JvmStatic external fun compositePublicKey(sk: ByteArray, pk: ByteArray): Int
    @JvmStatic external fun compositeSign(sk: ByteArray, msg: ByteArray, ctx: ByteArray, sig: ByteArray): Int
    @JvmStatic external fun compositeVerify(pk: ByteArray, msg: ByteArray, ctx: ByteArray, sig: ByteArray): Int
}
