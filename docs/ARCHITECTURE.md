# Architecture

## Crate graph

```
                      ic-core        (errors, traits, ct, zeroize, entropy, codec)
                         │
   ┌──────────┬──────────┼──────────┬───────────┬───────────┐
ic-hash   ic-cipher   ic-pkix    ic-ontology  ic-json    ic-vectors
   │          │      (DER, PEM,  (registry,   (JSON)     (test-only)
 ic-mac ──────┤       PKCS#8,     query,
   │          │       X.509)      select)
   ├──────┬───┴────┬────────┬─────────┬─────────┐
ic-kdf ic-drbg   ic-ec    ic-rsa   ic-mlkem  ic-mldsa
          (ic-ec, ic-mac, ic-cipher) ──> ic-hpke
          (ic-ec, ic-mlkem, ic-hpke, ic-kdf) ──> ic-ratchet
          (ic-ec, ic-rsa, ic-mldsa, ic-pkix) ──> ic-sig
          (ic-hash) ──> ic-lms
          (ic-hash) ──> ic-xmss
          (ic-hash, ic-mac) ──> ic-slhdsa
   └──────┴────────┴────────┴─────────┴─────────┴──────> ic-fips
                                    (policy, self-tests, service indicator)
                                            │
                                     ironcrypto   (facade + prelude)
                                            │
                                         ic-cli      (ic: CLI + MCP server)

                   ic-rustls   (a rustls CryptoProvider over the above)
                   ic-ffi      (a C ABI over ic-mldsa, ic-ec, ic-sig, ic-drbg)
```

The arrows are simplified: each crate depends on `ic-core` and on the crates
it builds on, and `cargo tree -p <crate>` gives any one exactly.

No crate depends on anything outside this graph except `ic-rustls`, which
implements rustls's traits and so depends on rustls. There are no build scripts
and no C. `cargo tree` is the whole picture.

## Design decisions, and what they cost

### Zero dependencies

Every third-party crate is a supply-chain surface, a `no_std` risk, and a
version-conflict source. A cryptography library is exactly where those costs are
least acceptable, so the workspace has none — not even `serde` or `zeroize`. The
price is that JSON serialization, JSON *parsing* (for the MCP server), hex,
base64, and secret erasure are all implemented here. They total a few hundred
lines and each one is directly tested.

### `no_std` first

Every crate is `#![no_std]` unless the `std` feature is on, and `std` only ever
buys `String`-returning conveniences and the OS entropy backend. CI
cross-compiles `ironcrypto` to `thumbv7em-none-eabihf`, `thumbv6m-none-eabi`,
`riscv32imac-unknown-none-elf`, `wasm32-unknown-unknown`, and `x86_64-unknown-none`, because a
`--no-default-features` build on a host with `std` available does not actually
prove anything.

### Nothing panics

Every fallible operation returns `ic_core::Result`. There are no `unwrap`s on
caller-controlled input and no indexing that a caller can drive out of bounds.
An agent driving this library in a sandbox should get an `Err`, not an abort.

`ErrorKind` is small, closed, and mirrored into the ontology's error catalog
with recovery semantics attached, so a caller can distinguish "retry",
"re-parameterize", and "stop" without parsing English.

### Constant time by construction, not by inspection

- **AES** computes its S-box algebraically (`x^254` in GF(2^8), then the affine
  map) instead of reading a 256-byte table. No secret ever reaches an address
  bus.
- **GHASH** multiplies bit by bit rather than using a key-derived table.
- **Curve25519** uses a Montgomery ladder with constant-time conditional swaps,
  and Ed25519 uses the complete `add-2008-hwcd-3` formula, so scalar
  multiplication is a single branch-free loop with no exceptional cases.
- **Scalar reduction mod L** is a fixed 512-iteration shift-and-conditional-
  subtract: slower than Barrett, but with no data-dependent control flow and
  short enough to audit by reading.
- **Tag comparison** goes through `ic_core::ct::verify`, which folds differences
  into an accumulator and passes the result through `black_box`.

The cost was throughput, and it was steep: around 1.4 MiB/s for AES-256 with
the byte-at-a-time S-box. Encryption now goes through a bitsliced form of the
same algebra: roughly 1.5 MiB/s for raw AES-256 blocks and 1 MiB/s for
AES-256-GCM on the portable path. The README carries the current figures.

### ...with an accelerated backend where the CPU offers one

On x86-64 with AES-NI and `PCLMULQDQ`, a second backend is selected at runtime,
which moves raw AES to the GiB/s range and AES-256-GCM to a few GiB/s; the
README carries the current figures. Both
instructions have data-independent latency and touch no tables, so the
constant-time property is preserved rather than traded away.

Two design choices keep this from becoming a second thing to trust:

* **Key expansion is not duplicated.** The accelerated backend loads the
  *portable* key schedule into SIMD registers. Expansion happens once per key
  and is not on the hot path, so a second implementation would buy nothing and
  risk a divergence — notably for AES-192, whose SIMD key schedule is the
  fiddliest part of a typical AES-NI implementation.
* **It is differentially tested, not independently trusted.** Every accelerated
  path is asserted equal to the portable one, block for block, across all key
  lengths and every batch boundary; the portable one is validated against the
  published vectors. The accelerated code is an optimization held to the output
  of something already known correct.

Accelerating AES alone would have been nearly pointless: the portable GHASH
costs 128 iterations per block, so it, not the cipher, dominated AES-GCM. That
is why `PCLMULQDQ` GHASH landed alongside AES-NI rather than after it.

`ic_ontology::runtime::backend()` reports which backend is live, and the
selector consults it — so on a machine with AES instructions `recommend` picks
AES-256-GCM, and on one without it picks ChaCha20-Poly1305. The library tells
you which case you are in rather than assuming.

### Secrets are erased

`Zeroizing<T>` wipes on drop via `write_volatile` plus a `compiler_fence`.
Round-key schedules (the AES-NI and ARMv8 ones as well as the portable one),
DRBG state and the copies of it each step makes, sponge state, SHA-2 chaining
state and SHA-512's message schedule, Poly1305 accumulators, and intermediate
buffers all zeroize, on error returns too. What no `Drop` reaches: digests and
MAC tags are `Copy` values the caller owns, and a value moved by the compiler
can leave a copy behind it. AEAD `open_detached` wipes `in_out` before
returning an authentication error, so a caller that ignores the `Result` still
cannot read unauthenticated plaintext.

### The ontology is a peer, not a doc comment

`ic-ontology` does not depend on the implementation crates, and the
implementation crates do not depend on it. They are joined by string identifiers
(`Algorithm::ID`) and held together by tests in `ironcrypto` and `ic-fips`
that assert the join is intact: sizes match, paths resolve, self-tests exist.

That direction of dependency matters. The ontology can describe algorithms that
are not implemented — which is the whole reason a FIPS-constrained agent gets an
honest "not available here" instead of a substitution.

### One implementation behind two front ends

`ic-cli/src/ops.rs` holds every operation. The CLI and the MCP server are thin
shells over it, so `ic ontology show sha2-256 --json` and the MCP
`ontology_show` tool return byte-identical data. A human debugging an agent's
behaviour can reproduce it from a shell.

## Where things live

| crate | contents |
|---|---|
| `ic-core` | `Error`/`ErrorKind`, the algorithm traits, `ct`, `Zeroizing`, OS entropy, CPU detection, hex/base64 |
| `ic-hash` | SHA-2 (two shared cores, six variants), SHA-3/SHAKE (one sponge), SP 800-185 (cSHAKE, KMAC's core, TupleHash, ParallelHash), BLAKE2b and BLAKE2s (one module), BLAKE3 (serial, after the authors' reference implementation) |
| `ic-mac` | HMAC generic over `Digest`, CMAC generic over `BlockCipher`, KMAC over cSHAKE |
| `ic-cipher` | GF(2^8) arithmetic, AES (bitsliced portable + AES-NI), SP 800-38A modes, AES key wrap (KW, KWP), GCM (portable + PCLMULQDQ GHASH, and fused AES-NI/VAES kernels on x86-64 in `gcm_x86`), GCM-SIV, ChaCha20, Poly1305, and Shamir secret sharing over the same GF(2^8) |
| `ic-cipher::aes::aarch64` | The ARMv8 AES backend, behind the off-by-default `aarch64-crypto` feature. Written on x86; executed under QEMU user-mode emulation (`scripts/test-aarch64.sh`), not yet on ARM hardware; CI's arm64 macOS runner would exercise it there |
| `ic-cipher::pmull`, `armv8_ghash`, `armv8_ghash_model` | GHASH on `PMULL`, behind the same feature: the structure as macros, the real backend, and a software model of `PMULL`/`RBIT`/`EXT` that expands the same macros on any host. With it and the AES backend both live, the ontology reports `hardware-accelerated` on ARM |
| `ic-hash::sha2::aarch64`, `armv8_rounds`, `armv8_model` | SHA-256 and SHA-512 on the ARMv8 `SHA2`/`SHA512` instructions, behind `ic-hash`'s `aarch64-crypto` feature, arranged the same way: shared macros, the real backend, and a model of the instructions from the Arm ARM pseudocode |
| `ic-cipher::aes::armv8_model` | A software model of AESE/AESMC/AESD/AESIMC from their FIPS 197 definitions, driven by the same macro the real backend expands. Runs everywhere, and is how the ARM round structure is checked on a host with no ARM hardware. It found a wrong decryption key schedule that review did not |
| `ic-kdf` | HKDF, PBKDF2, SP 800-108 counter mode, Argon2id/i/d (AVX2 compression behind runtime detection, the crate's one `unsafe` module) with PHC strings, scrypt with PHC strings, passphrase sealing, verify-only bcrypt and yescrypt, and `password`, which verifies any of those stored formats and returns its Argon2id replacement |
| `ic-drbg` | HMAC_DRBG, CTR_DRBG, and `Rng` (OS-seeded, auto-reseeding) |
| `ic-ec` | GF(2^255-19) field, X25519, Ed25519; a limb-generic Montgomery field, one Jacobian group law, ECDSA and ECDH, instantiated for P-256, P-384 and P-521, with P-256's and P-384's scalar multiplications on AVX-512 IFMA where the CPU has it (`nist::ifma`, its point formulas generated by `scripts/gen_nist_ifma.py`; `nist_backend()` reports it); hashing to P-256 (RFC 9380) and the OPRF in all three modes (RFC 9497) on top. `ct_probes`, behind the off-by-default `ct-probes` feature, exposes P-256 field and scalar operations to `scripts/ct-audit` and is not API |
| `ic-rsa` | fixed-capacity bignums, Montgomery modular exponentiation, CRT private operations with output verification, PKCS#1 v1.5 and PSS signatures, Miller-Rabin key generation |
| `ic-json` | an RFC 8259 reader and writer, extracted from the CLI once the test harness needed it too |
| `ic-vectors` | loads test vectors supplied from outside the repository; test-only |
| `ic-mldsa` | ML-DSA-44, -65 and -87, one body instantiated per set: ring arithmetic and NTT, rounding and hints (FIPS 204 alg. 35-40), bit packing (alg. 16-21), samplers (alg. 29-34), and key generation, signing and verification. Each set is checked against its own ACVP ML-DSA-keyGen-FIPS204 and ML-DSA-sigGen-FIPS204 cases. Without `std` neither the matrix nor the decoded secret key is held whole, for stack use; with `std` both are held on the heap, for speed, and the `_streamed` functions (`sign_streamed`, `verify_streamed`, `keygen_streamed` and the rest) take the no-`std` path in any build and allocate nothing. `tests/robustness.rs` separately establishes that verification is total and sound against hostile input, which is a different question from correctness |
| `ic-hpke` | HPKE (RFC 9180) base mode: DHKEM(X25519, HKDF-SHA256) or DHKEM(P-256, HKDF-SHA256) with HKDF-SHA256, or DHKEM(P-384, HKDF-SHA384) with HKDF-SHA384, and AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305, built on `ic-ec`, `ic-mac` and `ic-cipher`. Also OPAQUE-3DH over P-256 (RFC 9807), on `ic-ec`'s OPRF, with Argon2id or scrypt from `ic-kdf` to stretch the password. A recipient's private key may be held outside the process, behind `DhPrivate`, with `setup_receiver_with` validating `enc` before the key multiplies. X25519 is checked against RFC 9180 A.1.1; P-256 against every base-mode CFRG vector for the suite and RFC 9180 A.3.1 and A.5.1; P-384, which no published vector covers, against an independent implementation anchored on the CFRG's P-256 and P-521 vectors and against pyca/cryptography's HPKE |
| `ic-hpke` | HPKE (RFC 9180) base mode: DHKEM(X25519, HKDF-SHA256) with HKDF-SHA256, or DHKEM(P-384, HKDF-SHA384) with HKDF-SHA384, and AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305, built on `ic-ec`, `ic-mac` and `ic-cipher`. Also OPAQUE-3DH over P-256 (RFC 9807), on `ic-ec`'s OPRF, with Argon2id or scrypt from `ic-kdf` to stretch the password. X25519 is checked against RFC 9180 A.1.1; P-384, which no published vector covers, against an independent implementation anchored on the CFRG's P-256 and P-521 vectors and against pyca/cryptography's HPKE |
| `ic-ratchet` | end-to-end messaging: PQXDH with ML-KEM-1024, then the Triple Ratchet (the Double Ratchet with header encryption and the Sparse Post-Quantum Ratchet over the ML-KEM Braid), from Signal's public-domain specifications and not wire-compatible with Signal (separate Ed25519 and X25519 identity keys, new protocol strings). Sessions change only through a commit that stores the next state before releasing a ciphertext or plaintext; sealed sender over X-Wing, QR provisioning over MLKEM1024-P384, safety numbers. Built on `ic-ec`, `ic-mlkem` (whose incremental encapsulation the Braid needs), `ic-hpke`, `ic-kdf`, `ic-mac` and `ic-cipher`. No published vectors exist; key derivations are checked against an independent transcription. Empty under `ic_approved_only` |
| `ic-lms` | HSS/LMS hash-based signature verification: RFC 8554 with RFC 9858's parameter sets, as SP 800-208 approves them -- four hashes, every Winternitz width and tree height, hierarchies of one to eight levels. Verification only, by design: an LMS private key is a set of one-time keys, and keeping count of the ones used is a device's job. No allocation, bounded work. Checked against all six cases the RFCs publish and an independent implementation for the rest |
| `ic-xmss` | XMSS and XMSS^MT signature verification: RFC 8391 with the parameter sets SP 800-208 approves -- SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192, twelve single-tree and thirty-two multi-tree sets -- refusing RFC 8391's SHA-512 and SHAKE128 sets. Verification only, by design, as for `ic-lms`. No allocation, bounded work, variable time on public data. Checked against RFC 9802's certificate examples, liboqs's known-answer files and the reference implementation's test outputs |
| `ic-slhdsa` | SLH-DSA (FIPS 205): WOTS+, XMSS, the hypertree and FORS over SHA-2 or SHAKE, one body for all twelve parameter sets, chosen at run time. Key generation, hedged and deterministic signing, and verification, writing into the caller's buffers with no allocation; the tree hash is iterative and holds one node per level. Checked against NIST's ACVP vectors for every set |
| `ic-sig` | one `verify` for every signature algorithm, over a public key parsed from a `SubjectPublicKeyInfo` and a signature in X.509's encoding: what a certificate validator or a TLS handshake calls. It dispatches to `ic-ec`, `ic-rsa` and `ic-mldsa` and implements no algorithm. The signing counterpart is an interface, `ic_core::sig::Signer`, so a key in an HSM, a TPM or a key service signs through the same call as one in memory. Checked against signatures and certificates OpenSSL made; and `SoftwareSigner`, the implementation of `ic_core::sig::Signer` for a PKCS#8 key held in memory |
| `ic-mlkem` | ML-KEM-512, -768 and -1024, one body instantiated per set: the ring Z_q[X]/(X^256+1), NTT, packing, samplers, K-PKE and the FO transform, with the matrix sampled per entry rather than held. Each set is checked against its own ACVP ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203 cases |
| `ic-pkix` | strict DER reader and writer, PEM, SubjectPublicKeyInfo, PKCS#8 (including ML-DSA's three RFC 9881 forms), SEC1, Ecdsa-Sig-Value, and X.509 issuance for one profile; depends only on `ic-core` and performs no cryptography |
| `ic-ontology` | vocabulary, registry, query, selector, exports, runtime capabilities |
| `ic-ontology::standards` | The standards knowledgebase: the documents the registry cites, and the obligations they impose. Coupled to the code by tests - a met requirement names a file and a symbol, and both must exist |
| `ironcrypto/tests/hostile_input.rs` | Every public entry point that parses attacker-chosen bytes, held to three properties: total (never panics), sound (never accepts a forgery) and deep (enough input reaches the cryptography for the first two to mean something) |
| `ic-fips` | state machine, approved-mode policy, CAST table, service indicator. Under `--cfg ic_approved_only` the non-approved algorithms are not compiled, in any crate, and the module starts, and stays, in approved mode |
| `ironcrypto` | facade, prelude, and the ontology/implementation agreement tests |
| `ic-cli` | shared ops, CLI, MCP server, SBOM, timing harness |
| `ic-ffi` | a C ABI for callers that are not Rust: ML-DSA-87, ECDSA P-384 with SHA-384, the two side by side, and the RFC 10073 composite, over caller buffers with integer status codes; a hand-written header (`include/ironcrypto_ffi.h`) held to the Rust by a test; optional hand-declared JNI entry points. No cryptography of its own. See [FFI.md](FFI.md); `bindings/react-native/` is the unbuilt React Native module over it |
| `ic-rustls` | IronCrypto as a rustls `CryptoProvider`: TLS 1.2 and 1.3, QUIC packet and header protection, signing and verification. The one crate that depends on something outside the workspace |

## Testing strategy

Three layers, each catching what the others cannot:

1. **Published vectors.** Every primitive is checked against its standard's
   test vectors. This catches implementation errors.
2. **Properties and edge cases.** Streaming matches one-shot at every buffer
   boundary; encryption inverts decryption; tampering is rejected; wrong lengths
   are refused; counters carry correctly; `[L]B` is the identity. This catches
   the bugs that vectors miss because vectors use convenient sizes.
3. **Differential agreement between backends.** Every accelerated path is
   asserted bit-for-bit equal to the portable one it replaces. This is what
   makes hand-written SIMD safe to add to a cryptography library: the fast code
   is never trusted on its own reading.
4. **Cross-layer agreement.** The ontology's declared sizes must equal the
   implementations' constants; every available entry must have a self-test;
   every relation edge must resolve. This catches documentation drift, which is
   the failure mode a self-describing library is most exposed to.

A deliberate choice in layer 1: where a published vector could not be verified
offline, the test was replaced with something honest — an independent
transcription of the specification's pseudocode (HMAC_DRBG), or a reconstruction
from the construction's definition (PBKDF2) — rather than asserting a constant
that might be wrong. `docs/FIPS.md` lists the provenance of every vector,
including the weak ones.
