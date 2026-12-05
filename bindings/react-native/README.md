# IronCrypto for React Native

**Unpublished. Unbuilt. Untested.** This directory is a skeleton: the
TypeScript, Kotlin and Swift here have not been compiled or run by anything,
and nothing here has been published to npm or anywhere else. Do not
`npm publish` it. It exists so that an app -- Frontier's Expo app first -- can
vendor it and finish the build on a machine with the Android and iOS
toolchains.

What *is* built and tested is underneath it: `crates/ic-ffi`, the C ABI it
calls, and that crate's JNI entry points (see "What has been checked"). All
cryptography happens there, in IronCrypto. The code here only moves bytes.

## What it offers

ML-DSA-87 (FIPS 204) and ECDSA P-384 with SHA-384 (FIPS 186-5, RFC 6979
nonces, low-s signatures), signed side by side and verified with both
required; each alone, for protocols that carry them separately; the RFC 10073
composite `id-MLDSA87-ECDSA-P384-SHA512`; key generation from the OS-seeded
DRBG; and a version and capability query.

```ts
import * as ic from '@nervosys/ironcrypto-react-native';

const keys = ic.generateHybridKeys();          // { mldsa87Seed, p384Scalar }
const pub = ic.hybridPublicKeys(keys);         // { mldsa87, p384 }
const sig = ic.signHybrid(keys, message);      // { mldsa87, es384 }
ic.verifyHybrid(pub, message, sig);            // true only if both verify
```

Every function throws `IronCryptoError` (with the `ic-ffi` status code) on a
malformed call, and a verification returns `false` only for a signature that
does not verify.

ML-DSA-87 alone is not a deployment: IronCrypto's ontology marks "sign with a
classical scheme alongside it and require both" as critical. Use
`signHybrid` and `verifyHybrid`. The composite's component keys must be
generated for it (`compositeGenerate`) and used nowhere else, so there is no
way to build one from the hybrid keys, and you should not try.

## Key storage

The private keys are a 32-byte ML-DSA-87 seed and a 48-byte P-384 scalar.
They are as sensitive as any signing key and must never reach `AsyncStorage`,
`MMKV`, a file, a log or a crash report.

- **Android:** keep them encrypted under an AES-256-GCM key that lives in the
  Android Keystore (StrongBox where available, and
  `setUserAuthenticationRequired` if every signature should need the user).
  Decrypt into memory only to sign, and overwrite the array after.
  `expo-secure-store` does exactly this wrapping.
- **iOS:** keep them in the Keychain with
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, so they neither sync nor
  restore to another device; add an access control with `.userPresence` or
  `.biometryCurrentSet` if every signature should need the user.
  `expo-secure-store` with `keychainAccessible: WHEN_UNLOCKED_THIS_DEVICE_ONLY`
  does this.

No platform keystore has ML-DSA, and the Secure Enclave signs with P-256
only, so the keystore protects these keys at rest and signing happens in
this library, in the app's memory. One exception is worth knowing: Android's
TEE-backed Keystore can generate a non-exportable P-384 key and sign
ECDSA-with-SHA-384 itself (StrongBox is only required to support P-256).
That would keep the P-384 half out of app memory on Android, through the
Keystore rather than this module, and is not offered here.

## Building

The native library is built from `crates/ic-ffi` in the release profile,
whose `panic = "abort"` should be kept.

- **Android**, with the NDK installed:
  `ANDROID_NDK_HOME=... scripts/build-android.sh` builds
  `libironcrypto_ffi.so` with the `jni` feature for `arm64-v8a` and `x86_64`
  into `android/src/main/jniLibs/`.
- **iOS**, on macOS with Xcode: `scripts/build-ios.sh` builds
  `libironcrypto_ffi.a` for `aarch64-apple-ios` and `aarch64-apple-ios-sim`
  and bundles them, with `ironcrypto_ffi.h` and `ios/IronCryptoFFI/module.modulemap`,
  as `ios/IronCryptoFFI.xcframework`, which the podspec vendors. Swift
  imports it as `IronCryptoFFI`.

Then add the package to the app (for example as a local Expo module) and
rebuild the native app; a JavaScript reload is not enough.

## Layout

| path | what it is | state |
|---|---|---|
| `src/index.ts` | the TypeScript API | unbuilt, untested |
| `android/.../IronCryptoNative.kt` | `external fun` declarations, one per JNI entry point in `crates/ic-ffi/src/jni.rs` | unbuilt; its names and types are checked against the Rust by `crates/ic-ffi/tests/header.rs` |
| `android/.../IronCryptoModule.kt` | the Expo module: sizes outputs, throws on a status | unbuilt, untested |
| `ios/IronCryptoModule.swift` | the Expo module, calling the C header | unbuilt, untested |
| `ios/IronCryptoFFI/module.modulemap` | the Clang module over `ironcrypto_ffi.h` | unbuilt |
| `ios/IronCrypto.podspec`, `android/build.gradle`, `expo-module.config.json`, `package.json` | packaging | unbuilt |
| `scripts/build-android.sh` | builds the `.so` files | run on Windows with NDK 27.2 |
| `scripts/build-ios.sh` | builds the xcframework | not run: needs macOS |

## What has been checked

In `crates/ic-ffi`, by `cargo test`: every C entry point round-trips and
agrees with the ordinary `ic_mldsa`, `ic_ec` and `ic_sig` APIs both ways;
every null pointer and wrong length is refused; RFC 6979 A.2.6, NIST's ACVP
ML-DSA-87 vectors, Wycheproof's ML-DSA-87 files and RFC 10073's composite
Appendix E pass through the C ABI; the header is parsed and compared with the
Rust; and the JNI entry points are run against a stand-in for the Java VM's
function table and compared with the C ones. Not checked: the real JVM, a
device, the Kotlin, the Swift, the TypeScript, Gradle, CocoaPods or Expo.

AGPL-3.0-or-later, with a commercial licence available from NERVOSYS. This
library holds no CMVP certificate and claims no FIPS validation.
