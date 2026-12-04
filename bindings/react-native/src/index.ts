// UNBUILT, UNTESTED: no TypeScript compiler or React Native app has
// consumed this file. See ../README.md.
//
// The TypeScript API of IronCrypto's React Native module. Every function is
// a thin call into the native module, which calls ic-ffi; no cryptography
// happens in JavaScript. Byte strings are Uint8Array throughout.

import { requireNativeModule } from 'expo-modules-core';

/** The native module: android/.../IronCryptoModule.kt and ios/IronCryptoModule.swift. */
interface NativeIronCrypto {
  abiVersion(): number;
  capabilities(): number;
  version(): string;
  randomSeed(): Uint8Array;
  mldsa87PublicKey(seed: Uint8Array): Uint8Array;
  mldsa87Sign(seed: Uint8Array, message: Uint8Array, context: Uint8Array, flags: number): Uint8Array;
  mldsa87Verify(publicKey: Uint8Array, message: Uint8Array, context: Uint8Array, signature: Uint8Array): number;
  p384Generate(): Uint8Array[]; // [scalar, uncompressed public key]
  p384PublicKey(scalar: Uint8Array, compressed: boolean): Uint8Array;
  p384Sign(scalar: Uint8Array, message: Uint8Array): Uint8Array;
  p384Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): number;
  mldsa87P384Sign(
    seed: Uint8Array,
    scalar: Uint8Array,
    message: Uint8Array,
    context: Uint8Array,
    flags: number,
  ): Uint8Array[]; // [ML-DSA-87 signature, P-384 signature]
  mldsa87P384Verify(
    mldsaPublicKey: Uint8Array,
    p384PublicKey: Uint8Array,
    message: Uint8Array,
    context: Uint8Array,
    mldsaSignature: Uint8Array,
    p384Signature: Uint8Array,
  ): number;
  compositeGenerate(): Uint8Array[]; // [private key, public key]
  compositePublicKey(privateKey: Uint8Array): Uint8Array;
  compositeSign(privateKey: Uint8Array, message: Uint8Array, context: Uint8Array): Uint8Array;
  compositeVerify(publicKey: Uint8Array, message: Uint8Array, context: Uint8Array, signature: Uint8Array): number;
}

const Native = requireNativeModule<NativeIronCrypto>('IronCrypto');

/** Status codes, as in ironcrypto_ffi.h. */
export const Status = {
  OK: 0,
  ERR_NULL: -1,
  ERR_LENGTH: -2,
  ERR_INVALID: -3,
  ERR_VERIFY: -4,
  ERR_RANDOM: -5,
  ERR_UNSUPPORTED: -6,
  ERR_MODULE: -7,
  ERR_REFUSED: -8,
  ERR_OVERLAP: -9,
  ERR_INTERNAL: -10,
  ERR_PANIC: -11,
} as const;

/** Sizes in bytes, as in ironcrypto_ffi.h. */
export const Sizes = {
  SEED: 32,
  MLDSA87_PUBLIC_KEY: 2592,
  MLDSA87_SIGNATURE: 4627,
  MAX_CONTEXT: 255,
  P384_SCALAR: 48,
  P384_PUBLIC_KEY: 97,
  P384_PUBLIC_KEY_COMPRESSED: 49,
  P384_SIGNATURE: 96,
  COMPOSITE_PRIVATE_KEY: 96,
  COMPOSITE_PUBLIC_KEY: 2689,
  COMPOSITE_MAX_SIGNATURE: 4731,
} as const;

/** Capability bits, as in ironcrypto_ffi.h. */
export const Capability = {
  MLDSA87: 1,
  ECDSA_P384: 2,
  MLDSA87_P384_PAIR: 4,
  COMPOSITE_MLDSA87_P384: 8,
  OS_RANDOM: 16,
  JNI: 32,
  APPROVED_ONLY: 64,
} as const;

const SIGN_HEDGED = 0;
const SIGN_DETERMINISTIC = 1;
const EMPTY = new Uint8Array(0);

/** A non-zero status from the native layer, other than a failed verification. */
export class IronCryptoError extends Error {
  constructor(
    readonly operation: string,
    readonly status: number,
  ) {
    super(`${operation} failed with IronCrypto status ${status}`);
    this.name = 'IronCryptoError';
  }
}

/** A verification's status: true for IC_OK, false for IC_ERR_VERIFY, otherwise an error. */
function verdict(operation: string, status: number): boolean {
  if (status === Status.OK) return true;
  if (status === Status.ERR_VERIFY) return false;
  throw new IronCryptoError(operation, status);
}

export interface SignOptions {
  /** ML-DSA context, at most 255 bytes. Empty unless the protocol sets one; the verifier must use the same. */
  context?: Uint8Array;
  /** Deterministic ML-DSA instead of hedged. Hedged is the better default. */
  deterministic?: boolean;
}

/** The two private keys of a hybrid signer. Keep both in the platform keystore. */
export interface HybridPrivateKeys {
  /** The ML-DSA-87 key: its 32-byte seed. */
  mldsa87Seed: Uint8Array;
  /** The ECDSA P-384 key: its 48-byte big-endian scalar. */
  p384Scalar: Uint8Array;
}

export interface HybridPublicKeys {
  /** 2592 bytes. */
  mldsa87: Uint8Array;
  /** SEC1: 97 bytes uncompressed, or 49 compressed. */
  p384: Uint8Array;
}

/** Two independent signatures over one message. Both must verify. */
export interface HybridSignature {
  /** ML-DSA-87, 4627 bytes. */
  mldsa87: Uint8Array;
  /** ECDSA P-384 with SHA-384, r || s, 96 bytes, low-s. */
  es384: Uint8Array;
}

export function abiVersion(): number {
  return Native.abiVersion();
}

export function version(): string {
  return Native.version();
}

export function capabilities(): number {
  return Native.capabilities();
}

/** Fresh keys for ML-DSA-87 and ECDSA P-384, both from the OS-seeded DRBG. */
export function generateHybridKeys(): HybridPrivateKeys {
  const [p384Scalar] = Native.p384Generate();
  return { mldsa87Seed: Native.randomSeed(), p384Scalar };
}

export function hybridPublicKeys(keys: HybridPrivateKeys, compressed = false): HybridPublicKeys {
  return {
    mldsa87: Native.mldsa87PublicKey(keys.mldsa87Seed),
    p384: Native.p384PublicKey(keys.p384Scalar, compressed),
  };
}

/** Sign with both algorithms: ML-DSA-87 under `context`, and ECDSA P-384 with SHA-384. */
export function signHybrid(keys: HybridPrivateKeys, message: Uint8Array, options: SignOptions = {}): HybridSignature {
  const [mldsa87, es384] = Native.mldsa87P384Sign(
    keys.mldsa87Seed,
    keys.p384Scalar,
    message,
    options.context ?? EMPTY,
    options.deterministic ? SIGN_DETERMINISTIC : SIGN_HEDGED,
  );
  return { mldsa87, es384 };
}

/** True only if both signatures verify. */
export function verifyHybrid(
  publicKeys: HybridPublicKeys,
  message: Uint8Array,
  signature: HybridSignature,
  context: Uint8Array = EMPTY,
): boolean {
  return verdict(
    'verifyHybrid',
    Native.mldsa87P384Verify(publicKeys.mldsa87, publicKeys.p384, message, context, signature.mldsa87, signature.es384),
  );
}

// ---- Single algorithms, for protocols that carry the signatures apart. ----
// ML-DSA-87 alone is not a deployment: verify an ECDSA P-384 signature beside it.

export function mldsa87PublicKey(seed: Uint8Array): Uint8Array {
  return Native.mldsa87PublicKey(seed);
}

export function mldsa87Sign(seed: Uint8Array, message: Uint8Array, options: SignOptions = {}): Uint8Array {
  const flags = options.deterministic ? SIGN_DETERMINISTIC : SIGN_HEDGED;
  return Native.mldsa87Sign(seed, message, options.context ?? EMPTY, flags);
}

export function mldsa87Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array = EMPTY,
): boolean {
  return verdict('mldsa87Verify', Native.mldsa87Verify(publicKey, message, context, signature));
}

/** A fresh P-384 scalar and its uncompressed public key. */
export function p384Generate(): { scalar: Uint8Array; publicKey: Uint8Array } {
  const [scalar, publicKey] = Native.p384Generate();
  return { scalar, publicKey };
}

/** The public key of a scalar. A scalar outside [1, n-1] throws ERR_INVALID: draw another. */
export function p384PublicKey(scalar: Uint8Array, compressed = false): Uint8Array {
  return Native.p384PublicKey(scalar, compressed);
}

/** ECDSA P-384 with SHA-384: RFC 6979 nonce, low-s, r || s. */
export function p384Sign(scalar: Uint8Array, message: Uint8Array): Uint8Array {
  return Native.p384Sign(scalar, message);
}

export function p384Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  return verdict('p384Verify', Native.p384Verify(publicKey, message, signature));
}

// ---- Composite id-MLDSA87-ECDSA-P384-SHA512 (draft-ietf-lamps-pq-composite-sigs-19). ----
// An Internet-Draft. Its component keys must be generated for it and used
// nowhere else: never assemble one from the hybrid keys above.

export function compositeGenerate(): { privateKey: Uint8Array; publicKey: Uint8Array } {
  const [privateKey, publicKey] = Native.compositeGenerate();
  return { privateKey, publicKey };
}

export function compositePublicKey(privateKey: Uint8Array): Uint8Array {
  return Native.compositePublicKey(privateKey);
}

export function compositeSign(privateKey: Uint8Array, message: Uint8Array, context: Uint8Array = EMPTY): Uint8Array {
  return Native.compositeSign(privateKey, message, context);
}

export function compositeVerify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array = EMPTY,
): boolean {
  return verdict('compositeVerify', Native.compositeVerify(publicKey, message, context, signature));
}
