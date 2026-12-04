// UNBUILT, UNTESTED: no Android toolchain has compiled this file. See README.md.
//
// The Expo module the TypeScript API calls. It sizes each output, calls the
// native method, and turns a non-zero status into an exception. Verifications
// return the status itself, which the TypeScript maps to true, false or an
// error. No cryptography happens here.
package ai.nervosys.ironcrypto

import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

class IronCryptoException(operation: String, status: Int) :
    CodedException("ERR_IRONCRYPTO", "$operation failed with IronCrypto status $status", null)

/** Sizes from ironcrypto_ffi.h. */
private object Len {
    const val SEED = 32
    const val MLDSA87_PUBLIC_KEY = 2592
    const val MLDSA87_SIGNATURE = 4627
    const val P384_SCALAR = 48
    const val P384_PUBLIC_KEY = 97
    const val P384_PUBLIC_KEY_COMPRESSED = 49
    const val P384_SIGNATURE = 96
    const val COMPOSITE_PRIVATE_KEY = 96
    const val COMPOSITE_PUBLIC_KEY = 2689
    const val COMPOSITE_MAX_SIGNATURE = 4731
}

private fun check(operation: String, status: Int) {
    if (status != 0) throw IronCryptoException(operation, status)
}

private inline fun out(operation: String, len: Int, call: (ByteArray) -> Int): ByteArray {
    val buf = ByteArray(len)
    check(operation, call(buf))
    return buf
}

class IronCryptoModule : Module() {
    override fun definition() = ModuleDefinition {
        Name("IronCrypto")

        Function("abiVersion") { IronCryptoNative.abiVersion() }
        Function("capabilities") { IronCryptoNative.capabilities() }
        Function("version") { IronCryptoNative.version() ?: "" }

        Function("randomSeed") { out("randomSeed", Len.SEED) { IronCryptoNative.randomSeed(it) } }

        Function("mldsa87PublicKey") { seed: ByteArray ->
            out("mldsa87PublicKey", Len.MLDSA87_PUBLIC_KEY) { IronCryptoNative.mldsa87PublicKey(seed, it) }
        }
        Function("mldsa87Sign") { seed: ByteArray, msg: ByteArray, ctx: ByteArray, flags: Int ->
            out("mldsa87Sign", Len.MLDSA87_SIGNATURE) { IronCryptoNative.mldsa87Sign(seed, msg, ctx, flags, it) }
        }
        Function("mldsa87Verify") { pk: ByteArray, msg: ByteArray, ctx: ByteArray, sig: ByteArray ->
            IronCryptoNative.mldsa87Verify(pk, msg, ctx, sig)
        }

        Function("p384Generate") {
            val scalar = ByteArray(Len.P384_SCALAR)
            val pk = ByteArray(Len.P384_PUBLIC_KEY)
            check("p384Generate", IronCryptoNative.p384Generate(scalar, pk))
            listOf(scalar, pk)
        }
        Function("p384PublicKey") { scalar: ByteArray, compressed: Boolean ->
            if (compressed) {
                out("p384PublicKey", Len.P384_PUBLIC_KEY_COMPRESSED) {
                    IronCryptoNative.p384PublicKeyCompressed(scalar, it)
                }
            } else {
                out("p384PublicKey", Len.P384_PUBLIC_KEY) { IronCryptoNative.p384PublicKey(scalar, it) }
            }
        }
        Function("p384Sign") { scalar: ByteArray, msg: ByteArray ->
            out("p384Sign", Len.P384_SIGNATURE) { IronCryptoNative.p384Sign(scalar, msg, it) }
        }
        Function("p384Verify") { pk: ByteArray, msg: ByteArray, sig: ByteArray ->
            IronCryptoNative.p384Verify(pk, msg, sig)
        }

        Function("mldsa87P384Sign") { seed: ByteArray, scalar: ByteArray, msg: ByteArray, ctx: ByteArray, flags: Int ->
            val mldsaSig = ByteArray(Len.MLDSA87_SIGNATURE)
            val p384Sig = ByteArray(Len.P384_SIGNATURE)
            check("mldsa87P384Sign", IronCryptoNative.mldsa87P384Sign(seed, scalar, msg, ctx, flags, mldsaSig, p384Sig))
            listOf(mldsaSig, p384Sig)
        }
        Function("mldsa87P384Verify") { mpk: ByteArray, ppk: ByteArray, msg: ByteArray, ctx: ByteArray, msig: ByteArray, psig: ByteArray ->
            IronCryptoNative.mldsa87P384Verify(mpk, ppk, msg, ctx, msig, psig)
        }

        Function("compositeGenerate") {
            val sk = ByteArray(Len.COMPOSITE_PRIVATE_KEY)
            val pk = ByteArray(Len.COMPOSITE_PUBLIC_KEY)
            check("compositeGenerate", IronCryptoNative.compositeGenerate(sk, pk))
            listOf(sk, pk)
        }
        Function("compositePublicKey") { sk: ByteArray ->
            out("compositePublicKey", Len.COMPOSITE_PUBLIC_KEY) { IronCryptoNative.compositePublicKey(sk, it) }
        }
        Function("compositeSign") { sk: ByteArray, msg: ByteArray, ctx: ByteArray ->
            val sig = ByteArray(Len.COMPOSITE_MAX_SIGNATURE)
            val n = IronCryptoNative.compositeSign(sk, msg, ctx, sig)
            if (n < 0) throw IronCryptoException("compositeSign", n)
            sig.copyOf(n)
        }
        Function("compositeVerify") { pk: ByteArray, msg: ByteArray, ctx: ByteArray, sig: ByteArray ->
            IronCryptoNative.compositeVerify(pk, msg, ctx, sig)
        }
    }
}
