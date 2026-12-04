// UNBUILT, UNTESTED: no Swift compiler has built this file. See ../README.md.
//
// The Expo module the TypeScript API calls, over ironcrypto_ffi.h through
// the IronCryptoFFI module map. It sizes each output, calls ic-ffi, and turns
// a non-zero status into an exception. Verifications return the status
// itself, which the TypeScript maps to true, false or an error. No
// cryptography happens here.

import ExpoModulesCore
import IronCryptoFFI

final class IronCryptoException: GenericException<(String, Int32)> {
  override var reason: String {
    "\(param.0) failed with IronCrypto status \(param.1)"
  }
}

/// Call `body` with a pointer to `data`'s bytes and its length. An empty
/// `Data` passes a null pointer and zero, which ic-ffi accepts for a message
/// or a context and refuses with IC_ERR_NULL for anything required.
private func withBytes<R>(
  _ data: Data,
  _ body: (UnsafePointer<UInt8>?, Int) throws -> R
) rethrows -> R {
  try data.withUnsafeBytes { raw in
    try body(raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
  }
}

/// An output of `length` bytes filled by `body`, or an exception.
private func output(
  _ operation: String,
  _ length: Int32,
  _ body: (UnsafeMutablePointer<UInt8>?, Int) -> Int32
) throws -> Data {
  var out = Data(count: Int(length))
  let status = out.withUnsafeMutableBytes { raw in
    body(raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
  }
  guard status == IC_OK else {
    throw IronCryptoException((operation, status))
  }
  return out
}

public final class IronCryptoModule: Module {
  public func definition() -> ModuleDefinition {
    Name("IronCrypto")

    Function("abiVersion") { Int(ic_ffi_abi_version()) }
    Function("capabilities") { Int(ic_ffi_capabilities()) }
    Function("version") { String(cString: ic_ffi_version()) }

    Function("randomSeed") { () throws -> Data in
      try output("randomSeed", IC_SEED_LEN) { ic_random_seed($0, $1) }
    }

    Function("mldsa87PublicKey") { (seed: Data) throws -> Data in
      try withBytes(seed) { s, sn in
        try output("mldsa87PublicKey", IC_MLDSA87_PUBLIC_KEY_LEN) { ic_mldsa87_public_key(s, sn, $0, $1) }
      }
    }
    Function("mldsa87Sign") { (seed: Data, msg: Data, ctx: Data, flags: Int) throws -> Data in
      try withBytes(seed) { s, sn in
        try withBytes(msg) { m, mn in
          try withBytes(ctx) { c, cn in
            try output("mldsa87Sign", IC_MLDSA87_SIGNATURE_LEN) {
              ic_mldsa87_sign(s, sn, m, mn, c, cn, UInt32(truncatingIfNeeded: flags), $0, $1)
            }
          }
        }
      }
    }
    Function("mldsa87Verify") { (pk: Data, msg: Data, ctx: Data, sig: Data) -> Int in
      withBytes(pk) { p, pn in
        withBytes(msg) { m, mn in
          withBytes(ctx) { c, cn in
            withBytes(sig) { g, gn in Int(ic_mldsa87_verify(p, pn, m, mn, c, cn, g, gn)) }
          }
        }
      }
    }

    Function("p384Generate") { () throws -> [Data] in
      var scalar = Data(count: Int(IC_P384_SCALAR_LEN))
      var pk = Data(count: Int(IC_P384_PUBLIC_KEY_LEN))
      let status = scalar.withUnsafeMutableBytes { s in
        pk.withUnsafeMutableBytes { p in
          ic_p384_generate(s.bindMemory(to: UInt8.self).baseAddress, s.count,
                           p.bindMemory(to: UInt8.self).baseAddress, p.count)
        }
      }
      guard status == IC_OK else { throw IronCryptoException(("p384Generate", status)) }
      return [scalar, pk]
    }
    Function("p384PublicKey") { (scalar: Data, compressed: Bool) throws -> Data in
      try withBytes(scalar) { s, sn in
        compressed
          ? try output("p384PublicKey", IC_P384_PUBLIC_KEY_COMPRESSED_LEN) { ic_p384_public_key_compressed(s, sn, $0, $1) }
          : try output("p384PublicKey", IC_P384_PUBLIC_KEY_LEN) { ic_p384_public_key(s, sn, $0, $1) }
      }
    }
    Function("p384Sign") { (scalar: Data, msg: Data) throws -> Data in
      try withBytes(scalar) { s, sn in
        try withBytes(msg) { m, mn in
          try output("p384Sign", IC_P384_SIGNATURE_LEN) { ic_p384_sign(s, sn, m, mn, $0, $1) }
        }
      }
    }
    Function("p384Verify") { (pk: Data, msg: Data, sig: Data) -> Int in
      withBytes(pk) { p, pn in
        withBytes(msg) { m, mn in
          withBytes(sig) { g, gn in Int(ic_p384_verify(p, pn, m, mn, g, gn)) }
        }
      }
    }

    Function("mldsa87P384Sign") { (seed: Data, scalar: Data, msg: Data, ctx: Data, flags: Int) throws -> [Data] in
      var mldsaSig = Data(count: Int(IC_MLDSA87_SIGNATURE_LEN))
      var p384Sig = Data(count: Int(IC_P384_SIGNATURE_LEN))
      let status: Int32 = withBytes(seed) { s, sn in
        withBytes(scalar) { k, kn in
          withBytes(msg) { m, mn in
            withBytes(ctx) { c, cn in
              mldsaSig.withUnsafeMutableBytes { ms in
                p384Sig.withUnsafeMutableBytes { ps in
                  ic_mldsa87_p384_sign(s, sn, k, kn, m, mn, c, cn, UInt32(truncatingIfNeeded: flags),
                                       ms.bindMemory(to: UInt8.self).baseAddress, ms.count,
                                       ps.bindMemory(to: UInt8.self).baseAddress, ps.count)
                }
              }
            }
          }
        }
      }
      guard status == IC_OK else { throw IronCryptoException(("mldsa87P384Sign", status)) }
      return [mldsaSig, p384Sig]
    }
    Function("mldsa87P384Verify") { (mpk: Data, ppk: Data, msg: Data, ctx: Data, msig: Data, psig: Data) -> Int in
      withBytes(mpk) { a, an in
        withBytes(ppk) { b, bn in
          withBytes(msg) { m, mn in
            withBytes(ctx) { c, cn in
              withBytes(msig) { x, xn in
                withBytes(psig) { y, yn in
                  Int(ic_mldsa87_p384_verify(a, an, b, bn, m, mn, c, cn, x, xn, y, yn))
                }
              }
            }
          }
        }
      }
    }

    Function("compositeGenerate") { () throws -> [Data] in
      var sk = Data(count: Int(IC_COMPOSITE_PRIVATE_KEY_LEN))
      var pk = Data(count: Int(IC_COMPOSITE_PUBLIC_KEY_LEN))
      let status = sk.withUnsafeMutableBytes { s in
        pk.withUnsafeMutableBytes { p in
          ic_composite_generate(s.bindMemory(to: UInt8.self).baseAddress, s.count,
                                p.bindMemory(to: UInt8.self).baseAddress, p.count)
        }
      }
      guard status == IC_OK else { throw IronCryptoException(("compositeGenerate", status)) }
      return [sk, pk]
    }
    Function("compositePublicKey") { (sk: Data) throws -> Data in
      try withBytes(sk) { s, sn in
        try output("compositePublicKey", IC_COMPOSITE_PUBLIC_KEY_LEN) { ic_composite_public_key(s, sn, $0, $1) }
      }
    }
    Function("compositeSign") { (sk: Data, msg: Data, ctx: Data) throws -> Data in
      var written = 0
      var sig = try withBytes(sk) { s, sn in
        try withBytes(msg) { m, mn in
          try withBytes(ctx) { c, cn in
            try output("compositeSign", IC_COMPOSITE_MAX_SIGNATURE_LEN) {
              ic_composite_sign(s, sn, m, mn, c, cn, $0, $1, &written)
            }
          }
        }
      }
      sig.count = written
      return sig
    }
    Function("compositeVerify") { (pk: Data, msg: Data, ctx: Data, sig: Data) -> Int in
      withBytes(pk) { p, pn in
        withBytes(msg) { m, mn in
          withBytes(ctx) { c, cn in
            withBytes(sig) { g, gn in Int(ic_composite_verify(p, pn, m, mn, c, cn, g, gn)) }
          }
        }
      }
    }
  }
}
