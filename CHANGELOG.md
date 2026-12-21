# Changelog

All twenty-six crates share a version and are released together, so this covers
all of them.

## 0.12.0

### Added

- **Experimental offline cryptography, built only on request.** An
  authenticated one-time-pad channel (`ic_core::its`), a Toeplitz extractor
  with an explicit entropy budget (`Evidence::combine` adds up the batches a
  book is extracted in), threshold provisioning, a one-way restriction to
  these constructions, and `ic resilience` inventory, assessment, simulation
  and key budgeting. None of it is in a default build: it needs
  `RUSTFLAGS="--cfg ic_experimental"`, a compiler flag rather than a Cargo
  feature so that no dependency can turn it on, and `scripts/experimental.sh`
  checks that build. It has had no independent review and is not for real
  messages; see the [resilience checklist](docs/RESILIENCE.md). Local
  adapters for IronKeys counter custody and IronComplianceScanner evidence
  are in `integrations/resilience`.
- **`ic_fips::SelfTestReport::skipped`** and `TestOutcome::skipped`: tests
  not run, which `failures()` no longer lists.
- **FrodoKEM-640 and FrodoKEM-976, and eFrodoKEM**, in `ic-frodokem`: all
  twelve parameter sets of draft-longa-cfrg-frodokem-04 section 9, as
  `FrodoKem640Shake`, `FrodoKem640Aes`, `FrodoKem976Shake`, `FrodoKem976Aes`
  and `EFrodoKem640Shake` to `EFrodoKem1344Aes`, beside the existing
  FrodoKEM-1344 types, from one body generic over the parameter set. Each
  reproduces every byte of all 100 of the designers' known-answer cases
  (microsoft/PQCrypto-LWEKE at 6f92cb7, `FrodoKEM/KAT/` and `eFrodoKEM/KAT/`;
  `testvectors/frodokem-*.json` and `efrodokem-*.json`). Each type carries
  its sizes as associated constants; the crate-level constants stay
  FrodoKEM-1344's. Not FIPS approved, and for use only in a hybrid with an
  ECDH share: `recommend` never offers any set on its own, and this library
  has no hybrid built on the new sets. eFrodoKEM must not be used for 2^8 or
  more ciphertexts to one public key (critical constraint
  `efrodokem-fewer-than-256-ciphertexts`), which the API cannot enforce.
- **Ontology entries** for the ten new sets, replacing the planned
  `frodokem` entry; its aliases `frodo` and `frodokem` now name
  `frodokem-1344-shake`, `efrodokem` names `efrodokem-1344-shake`, and
  `frodokem-640` and `frodokem-976` name the SHAKE sets.
- **Ten self-tests**, one per new set, each the designers' known-answer case
  0 through key generation, encapsulation and decapsulation: 170 in the
  default build (173 with `--cfg ic_experimental`, 96 under
  `--cfg ic_approved_only`, unchanged), with a new integrity tag.
- **An ontology entry for HMAC-SHA-1**, `hmac-sha-1` (alias `hmac-sha1`):
  deprecated, not implemented, and never recommended, with the constraint
  `sha1-withdrawn-by-2030` and a note quoting SP 800-131A Rev. 2 Table 9,
  SP 800-57 Part 1 Rev. 5 Table 3 and NIST's 2022 retirement announcement,
  so that a scanner reading the registry can classify it. The `sha-1`
  entry's note now says why it stays Disallowed although SP 800-131A Rev. 2
  Table 8 rates SHA-1 Acceptable for non-signature applications.
- **The fe64 inversion's composition obligations are proved in Lean**
  (`scripts/fe64_proof_map/`): all 461 composition postconditions of a
  round, the 1,466 preconditions of its 75 stages, and normalization's,
  against IronProof's pinned targets. Proof scripts only; the library is
  unchanged.

### Fixed

- **A host restricted to the offline constructions could not start.**
  Applying the restriction before `ic_fips::initialize`, as its
  documentation asks on every restart, made the computational self-tests
  refuse; `initialize` counted that as failure and latched the error state,
  which shut the offline channel down too. Under the restriction it now runs
  only the three information-theoretic self-tests and reports the rest as
  skipped. Unreleased code; found in review.
- **`ic --json resilience inventory`** passed `resilience` to the subcommand
  as its own name; flags before the command are now passed on.
- **Attributions to the December 2026 advisories** were corrected where they
  said more than the sources: NSA's press release says owners and operators
  "must prioritize implementation of" CNSA 2.0 rather than that it directs
  National Security Systems; the CNSA 2.0 algorithm names are cited to the
  advisory's Table I, not to the 2022 announcement, which named
  CRYSTALS-Kyber and -Dilithium; and the rustls CNSA 2.0 profile is this
  library's answer to the advisory's action 5, not something the advisory
  names. SECURITY.md now cites the joint statement's full text.

- **HKDF-SHA-384 left the last word of a block of output in dead stack**,
  without `std`, in an unoptimised build without debug information: the
  configuration the 0.11.0 publication record lists as unresolved, which
  reproduced on 0.10.2. SHA-2's finalizers converted the digest with
  `to_be_bytes` in their own frame, which an unoptimised build does not
  inline and whose temporaries kept the last word converted. They now
  convert in a function of their own and, unoptimised, scrub the stack it
  used; optimised builds are unchanged. `scripts/check.sh` now runs the
  ic-kdf residue test in that configuration as well.

## 0.11.0

### Added

- **SHA-1 collision detection for existing object IDs.**
  `ic_hash::Sha1Dc` verifies public data already identified by SHA-1,
  including Git objects. It supports streaming and one-shot hashing and
  refuses inputs when the collision detector matches. Tests compare digest
  output against published vectors and the detection filter against Stevens
  and Shumow's reference implementation. SHA-1 remains excluded from the
  algorithm registry's recommendations and is absent from approved-only
  builds.

## 0.10.2

### Changed

- **The fe64 inversion runs all ten of its rounds through one function.**
  Since 0.9.0 its first round was inlined so the constant starting state
  could fold, and its last skipped the dead `g` and `e`. Neither copy
  matched the round IronProof proves, so its chain target for the
  inversion no longer applied to the code. Now all ten call `round`, and
  the chain proves again: each round's entry and exit conditions across
  the ten calls, and a result reduced below p. It does not prove the
  result is the inverse. Its target pins the ten calls (code with nine is
  refused). That ten rounds suffice (600 >= 590 divsteps) is Bernstein and
  Yang's bound, which neither the tests nor IronProof checks: the tenth
  round matters only for inputs needing more than 540 divsteps, and 20,000
  random inputs needed at most 529. The inversion measured the same (about
  840 ns, against 16.5 µs for an X25519 agreement's ladder).

### Fixed

- **ML-DSA's dead-stack residue test no longer fails about one run in a
  hundred.** It looked for any eight-byte run of the raw `s1` and `s2` in
  the stack below a signing call. Their coefficients lie in `[-eta, eta]`,
  so eight bytes are a pair of small integers, and a key's `s1` holds
  nearly every such pair. Where ASLR put the test thread's stack below
  0x5_0000_0000, a saved stack pointer's high half (1 to 4) followed by an
  `i64` of -2 read as one, in every signing call at once; it refused a
  push on 2026-12-14. The bytes were the test's own frame, not key
  material. Raw `s1` and `s2` are now matched at 32 bytes, eight
  coefficients; every other needle stays at eight. A test pins the run
  that failed, and another shows a copied polynomial, and any eight
  coefficients of one, is still found. 600 runs under load, which failed
  about ten before, all pass. The library is unchanged.

## 0.10.1

### Fixed

- **P-521's AVX2 table scan no longer loads its mask with `vmovsd`.** The
  mask was built with `_mm256_set1_epi64x` and its low half reused for the
  two-word tail, so LLVM loaded it with `vmovsd` before broadcasting it.
  IronProof could not confirm `vmovsd` against Intel's list of
  data-operand-independent timing instructions, so `ct_p521_adx_scan_affine`
  was "unknown" there, and the comment that every instruction was on the list
  said more than could be checked. The mask is now broadcast in `asm!` by
  `vbroadcastsd` from memory, as P-256's scan compiles, and the tail uses its
  low half. A new test checks one mask, none, and every pair.
- **P-521's AVX-512 IFMA doubling and addition no longer compile to
  floating-point shuffles.** `double4` and `add4` were written with integer
  intrinsics, but LLVM turned their lane shuffles into `vblendps`,
  `vunpcklpd`, `vunpckhpd` and `vmovlhps`. Those four are not on Intel's list
  of data-operand-independent timing instructions, so IronProof could not
  prove `ct_p521_ifma_mul_scalar` constant-time. The shuffles are now
  `vpermq`, `vpblendd` and `vpxor` in `asm!`, and neither function's listing
  has a floating-point shuffle left. A new test checks each asm shuffle
  against its intrinsic at every immediate used. This costs about 3%: the
  scalar multiplication measured 133–135 µs before and 138–143 µs after,
  alternating runs on one machine. Three loops LLVM used to unroll now run
  as loops over fixed limb counts, so the probe's reviewed loop count rises
  from 11 to 16.
- **P-521's AVX-512 IFMA scalar multiplication no longer moves secrets with
  floating-point instructions.** IronProof's check of the shuffle change above
  found 84 more instructions with a secret operand that are not on Intel's
  list: `double4` and `add4` loaded and stored their limbs with `vmovaps`
  (68) and reloaded one spilled limb with `vmovups`, and `mul_scalar_impl`
  copied its result to the caller with `vmovups` (14) and cleared a register
  that had held it with `vxorps`. The two functions now load and store with
  `vmovdqa` in `asm!`. The only floating-point moves left in them carry the
  zero vector. `mul_scalar_impl` now writes its result into an out-parameter
  through `Point::cmov`, which compiles to scalar `xor` and `and`. The
  instructions IronProof named are gone from the listing. Whether
  constant time now proves is IronProof's to confirm. This costs about 2%
  more (135–137 µs to 138–139.5 µs), about 5% since 0.10.0.
- **The 0.3.0 entry on ChaCha20 keystream reuse named the wrong first
  version.** It said 0.2.7. Every release before 0.3.0 is affected, 0.1.0 to
  0.2.24: each ships the overflow guard that cannot fail in front of the
  AVX2 eight-block path. Run on an AVX2 CPU, `chacha20_xor` with counter
  `2^32 - 4` and 1,024 bytes accepted the call and repeated counter 0's
  keystream in 0.2.0, 0.2.1, 0.2.2, 0.2.3, 0.2.4, 0.2.5, 0.2.19, 0.2.20 and
  0.2.24, and 0.3.0 refused it with `CounterExhausted`. The 0.1.x releases,
  all yanked, were read from the published crates, not run.

## 0.10.0

### For reviewers: constant-time audit rule changes

What `scripts/check-ct.py` allows or requires that it did not in 0.9.0.
No existing rule or existing symbol's ceiling was widened or modified;
`scripts/test-check-ct.py` (153 tests) tests every addition both ways.

- **`"renamed counter loop"`** (new, x86-64, scoped by ceiling): excuses a
  counted loop whose 64-bit counter begins at an immediate-initialized 64-bit
  GPR on every entry edge and flows via whole 64-bit `movq` register copies,
  optional non-escaping stack spill/reload, and constant steps back into the
  header register on every back edge (`X86Body._renamed_counter` /
  `_renamed_counter_from`). Only probes explicitly budgeting `"renamed counter
  loop"` in `X86_EXCUSE_CEILINGS` may use it (currently only
  `ct_hmac_sha512_one_shot_bmi2`, ceiling 1, for `hmac_outer_bmi2`'s second
  loop). Tested in `scripts/test-check-ct.py`'s `RenamedCounterTests` across
  positive shapes, scoping/ceiling enforcement, and 29 adversarial negative
  subtests.
- **ARMv8 NEON vector-destination-only mnemonics (`_A64_DEST`):** added
  `"usubw"`, `"usubw2"` (the unsigned widening subtraction duals of
  `"uaddw"`/`"uaddw2"`), and `"tbl"` (in-register NEON table lookup over
  compile-time `.LCPI` constant shuffle indices) to `_A64_DEST` in
  `scripts/check-ct.py` so LLVM's auto-vectorized AArch64 ML-DSA `eta = 2`
  and `eta = 4` bit-pack/unpack loops are classified cleanly without
  misreporting vector destinations as GPR or NZCV-flag writes. Tested both
  ways in `scripts/test-check-ct.py`.

### Breaking

- **`ic_hpke::Aead` is now `#[non_exhaustive]`** with the addition of
  `Aead::ExportOnly` (`0xFFFF`). Exhaustive external matches on `ic_hpke::Aead`
  now require a wildcard arm (or an explicit `Aead::ExportOnly` arm).

### Added

- **`ic_hpke`: RFC 9180 `Kdf::Sha512` (`0x0003`), `Aead::ExportOnly` (`0xFFFF`), and `draft-ietf-hpke-hpke-06` one-stage SHAKE128 (`0x0010`) / SHAKE256 (`0x0011`) KDFs.**
  - Added `Kdf::Sha512` (`0x0003`, `Nh = 64`, `max_export_len = 16_320`, keyed
    in place via `ic_mac::HmacSha512`), `Kdf::Shake128` (`0x0010`, `Nh = 32`,
    `max_export_len = 65_535`), and `Kdf::Shake256` (`0x0011`, `Nh = 64`,
    `max_export_len = 65_535`), plus `Kdf::is_one_stage()` and
    `Kdf::max_export_len()`, across Base and PSK modes and `Context::export`.
  - Added `Aead::ExportOnly` (`0xFFFF`, `key_len = 0`, `nonce_len = 0`,
    `Aead::is_export_only()`), supporting export-only contexts across all
    DHKEM modes (X25519, P-256, P-384, `DhPrivate`) and all PQ/hybrid suites
    with both two-stage (RFC 9180 §5.1/§5.3) and one-stage
    (`draft-ietf-hpke-hpke-06` §5.1, `Nk = Nn = 0`) KDFs; `Context::{seal,open}*`
    and `pq::{seal,open}*` refuse `ExportOnly` with `InvalidParameter` (wiping
    buffers on `open*_in_place`).
  - Streamed, allocation-free `LabeledDerive` and `CombineSecrets_OneStage`
    over `ic_hash::{Shake128, Shake256}` enforce `u16::MAX` bounds on every
    `lengthPrefixed` input and export length, scrub dead Keccak frames via
    `stack_scrub::<2048>()`, key the AEAD in place, and wipe vector registers
    in `pq::in_slot`.
  - Verified end to end against `draft-ietf-hpke-pq-05` Appendices A.11
    (`MLKEM768-P256`, `SHAKE128`, `AES-256-GCM`) and A.12 (`X-Wing`,
    `SHAKE256`, `ChaCha20-Poly1305`) — all 10 encryptions and 5 exports each
    plus `base_nonce` and `exporter_secret` — extended `HpkeMlKem768P256` and
    `HpkeXWing` self-tests with A.11/A.12 first encryptions, and verified
    `Kdf::Sha512`, `Aead::ExportOnly`, and one-stage PSK mode against
    independent RFC 9180 and `draft-ietf-hpke-hpke-06` transcriptions plus
    release `stack_scrub` and `no_std_residue` suites. Only TurboSHAKE KDFs
    (`0x0012`/`0x0013`) remain unimplemented.
- **`ic_sig::cose`: RFC 9964 ML-DSA `COSE_Sign1` algorithms (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).**
  - Added `Algorithm::MlDsa44` (`-48`), `Algorithm::MlDsa65` (`-49`), and
    `Algorithm::MlDsa87` (`-50`) for FIPS 204 pure ML-DSA with empty context
    (`b""`) and raw signature bytes over RFC 9052 `Sig_structure`, available in
    both default and `ic_approved_only` builds (`Algorithm::DEFAULT` remains
    `Es384`).
  - Extended `cose::self_test()` with a deterministic ML-DSA-44 round-trip and
    modified-external-AAD refusal alongside RFC 9052 Appendix C.2.1; added
    hand-built deterministic CBOR wire-format verification, empty-context
    enforcement, cross-parameter/cross-family key refusal, and signature
    tampering/wrong-length tests across all three parameter sets; registered
    `RFC 9964` in `ic-ontology`.
- **`ic_sig::tsp`: RFC 9882 ML-DSA verification for RFC 3161 CMS time-stamp tokens (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).**
  - Added `id-ml-dsa-44`, `id-ml-dsa-65`, and `id-ml-dsa-87` verification in
    `ic_sig::tsp::verify` with RFC 9882 §2 absent `signatureAlgorithm`
    parameters (refusing explicit `NULL` or other parameters as `Unsupported`)
    and RFC 9882 §3.3 Table 1 SHA-2 digest floors (`ML-DSA-44`: SHA-256/384/512;
    `ML-DSA-65`: SHA-384/512; `ML-DSA-87`: SHA-512), available in both default
    and `ic_approved_only` builds.
  - Verified across all six Table 1 SHA-2 pairs, refusal and tampering suites,
    and an end-to-end post-quantum C2PA `COSE_Sign1` (`ML-DSA-87`) + `sigTst2`
    (`ML-DSA-87` + SHA-512 RFC 3161) verification test; registered `RFC 9882`
    in `ic-ontology`.

### Changed

- **Compiler warning hygiene (`ic-ec`, `ic-kdf`, `ic-mldsa`, `ic-sig`):**
  eliminated all remaining non-manifest compiler warnings across `no_std` tests
  and `ct-probes` builds (`ic-mldsa/src/lanes.rs`, `ic-sig/tests/no_alloc.rs`,
  `ic-kdf/src/argon2/avx2.rs`, `ic-ec/src/{fe64/edwards,f51x4,p384}.rs`)
  without changing runtime behavior or compiled CT probe output.

- **Compiled-code CT probes (`scripts/check-ct.py`, `docs/CONSTANT_TIME.md`,
  `docs/FIPS.md`, `docs/PLATFORMS.md`):** added 34 probes since 0.9.0 (+5
  closing remaining 0.9.0 Wave 2/3 kernel gaps and +29 covering the new
  Wave 1 secret-path assembly, SIMD, and specialized encoding kernels) —
  bringing the gate to **1,229 gating probe/target checks** across nine
  targets (324 per x86-64 target with 66 vector-register wipe checks and 9
  `STACK_CLEAN` checks each, 107 per AArch64 target, 51 per 32-bit target)
  plus 5 x86-64 feature-build checks (`+avx512f`: 1, `+bmi2+adx`: 4):
  - **0.9.0 gap closures (5):** `ct_safegcd_invert_448` (all 6 64-bit
    targets, 0 excuses), `ct_p521_adx_table_mul` (x86-64),
    `ct_sha512_digest_bmi2` (x86-64), `ct_hmac_sha512_one_shot_bmi2`
    (x86-64), and `ct_hmac_sha512_finish_bmi2` (x86-64).
  - **Wave 1 kernel probes (29 — 20 `X86_ONLY`, 9 `PQ_ENCODE_64` across all
    6 64-bit targets):** `ct_x25519_ifma_ladder` (`X86_WIPED`),
    `ct_p256_proj_double_n` (`X86_WIPED`), `ct_p256_proj_add_ct`
    (`X86_WIPED`, 0 excuses), `ct_p256_proj_scan16` (`STACK_CLEAN`, 0
    excuses), `ct_chacha20_short_pair_vl{,_xor}` (`X86_WIPED`),
    `ct_chacha20_short_quad` (`X86_WIPED`),
    `ct_chacha20_avx2_short_pair{,_xor}`, 11 `ic-mlkem` AVX2 probes
    (`ct_mlkem_avx2_sub_assign`,
    `ct_mlkem_avx2_decode_decompress_{1,4,5,10,11}`,
    `ct_mlkem_avx2_byte_encode_{4,5,10,11,12}`), `ct_mlkem_byte_encode_12`
    (`PQ_ENCODE_64`), and 8 `ic-mldsa` portable bit-packing/unpacking probes
    (`ct_mldsa_bit_pack_{eta2,eta4,t0}`,
    `ct_mldsa_bit_unpack_{eta2,eta4,t0,y18,y20}`, `PQ_ENCODE_64`). All 34
    probes (plus `STACK_CLEAN` on `ct_p256_proj_scan16`) were break-checked
    against injected violations.

### Performance

All figures below are controlled interleaved A/B IronCrypto-vs-IronCrypto
self-measurements on AMD Ryzen 9 9900X (`4c031c3` vs `integrate-0.10a`), with
byte-identical outputs asserted.

- **`ic_mldsa`: faster keygen (+ FIPS 140-3 PCT) and signing.**
  - Overlapped `lanes::keygen_with_hash` computes `ExpandA`, `ExpandS`,
    row-wise `t = A*s1 + s2`, `power2round_normalized_poly`, encoding, and
    `tr = H(pk, 64)` in one `KeccakX4`/`KeccakX8` schedule while retaining the
    public NTT matrix `A` in a single hosted `SignHeap` for the FIPS 140-3
    §10.3.A.2 pairwise consistency test (`pct_with_held_matrix` verifies
    `pk[..32] == sk[..32] == rho` in constant time, decodes all secret and
    public components afresh from the finished `pk`/`sk` byte buffers, runs
    full signing and verification, and zeroes/latches error state on any
    mismatch; covered by a single 64 KiB `stack_scrub`, keeping
    `keygen_streamed` zero-allocation).
  - Added lockstep constant-time `lanes::expand_mask`, specialized `encode.rs`
    word-level packing/unpacking across all 7 FIPS 204 widths, and
    `eta`-specialized `rej_bounded_block`.
  - Interleaved A/B medians: ML-DSA-44 keygen (+PCT) `124.2 -> 82.5 µs`
    (`1.51x`), ML-DSA-65 keygen (+PCT) `105.1 -> 80.1 µs` (`1.31x`),
    ML-DSA-87 keygen (+PCT) `135.0 -> 93.3 µs` (`1.45x`); ML-DSA-65 prepared
    sign `84.5 -> 72.2 µs` (`1.17x`), ML-DSA-87 sign `64.5 -> 58.7 µs`
    (`1.10x`), prepared sign `41.1 -> 38.1 µs` (`1.08x`).
- **`ic_mlkem`: faster encapsulation (from bytes) and decapsulation (key held).**
  - Added specialized `lanes::transposed_matrix_and_hash`, lockstep
    `lanes::encryption_noise`, and lockstep `lanes::noise_and_j` (overlapping
    `J(z || ct)` with re-encryption noise in one `KeccakX4` schedule), plus
    constant-time AVX2 `decode_decompress`, multiply-free bitwise AVX2
    `byte_encode`, AVX2 `Poly::sub_assign`, and direct borrowing of prepared
    key vectors.
  - Interleaved A/B medians: ML-KEM-768 encaps (bytes) `5.53 -> 4.48 µs`
    (`1.23x`), encaps (held) `2.74 -> 2.12 µs` (`1.29x`), decaps (held)
    `5.68 -> 4.44 µs` (`1.28x`); ML-KEM-1024 keygen `7.25 -> 6.14 µs`
    (`1.18x`), encaps (bytes) `8.40 -> 6.55 µs` (`1.18–1.28x`), encaps (held)
    `3.89 -> 2.93 µs` (`1.33x`), decaps (held) `7.60 -> 5.87 µs` (`1.29x`).
- **`ic_ec`: DAG-scheduled homogeneous projective P-256 IFMA and fused 251-step X25519 IFMA ladder.**
  - Switched P-256 IFMA `mul_scalar` and `joint_vartime` to homogeneous
    projective `(X/Z, Y/Z)` DAG-scheduled kernels (`p256_proj_double_n`,
    `p256_proj_add_ct`, `p256_proj_add_vt`, `p256_proj_madd_vt` over a static
    `.bss` `G_PROJ_TABLE`, and unrolled DOIT `scan16_p256_asm` in `ymm0..15`),
    dropping `p-256 ecdh agree` from `25.70 -> 17.83 µs` (`1.44x`) and
    `p-256 ecdsa verify` from `26.98 -> 18.73 µs` (`1.44x`).
  - Fused the 251-step clamped X25519 IFMA Montgomery ladder into
    `f51x4::x25519_ladder_loop_asm` (restructured 3-round DAG with in-loop
    public-index scalar bit extraction, eliminating the 2,008-byte `masks`
    stack array and 255 per-step call round-trips), dropping `x25519 agree`
    from `11.75 -> 9.93 µs` (`1.18x`).
- **`ic_cipher`: faster short-message ChaCha20-Poly1305 on x86-64.**
  - Added fused AVX-512VL/F short kernels (`short_pair_vl` with in-register
    64 B XOR, `short_quad` for `65..=192 B` in `zmm0..5`), straight-line AVX2
    `pair`/`two_pairs` assembly, 8-byte-aligned `PolyKeyBuf`/`PairBuf`/`QuadBuf`
    avoiding dynamic stack realignment, and register-resident BMI2/ADX
    `poly64::aead_tag` while preserving `vregs::Wipe` and dead-stack wiping.
  - Interleaved A/B medians: 64 B seal `366.4 -> 506.1 MiB/s` (`1.38x`), 64 B
    open `366.7 -> 488.3 MiB/s` (`1.33x`), 64 B seal with 13 B AAD
    `346.3 -> 495.2 MiB/s` (`1.43x`), 128 B `438.4 -> 942.2 MiB/s` (`2.15x`),
    192 B `629.3 -> 1,203.7 MiB/s` (`1.91x`).
- **`ic_rsa`: fused full-window dual 1024-bit IFMA kernel and AVX-512F `select`.**
  - Fused all 4 squarings (4-chain parallel symmetric squaring + 2-row
    Montgomery reduction) and window multiply into `amm3x2` with exact
    branch-free Kogge-Stone vector carry normalization (mutation-tested on
    17/18-limb carry cascades in both stages), and replaced SSE2 `select` with
    single-pass AVX-512F `vpternlogq` across 1024/1536/2048-bit CRT halves.
  - Interleaved A/B medians: RSA-2048 PKCS#1 sign `207.0 -> 171.0 µs`
    (`1.21x`), RSA-2048 PSS sign `198.8 -> 154.7 µs` (`1.29x`), with
    RSA-3072/4096 signing also faster and zero regressions on verification.
- **`ic_slhdsa`: 4.5–7.6x (AVX-512) and 3.1–4.9x (AVX2) faster SLH-DSA-SHAKE keygen, signing, and verification via batched `KeccakX8`/`KeccakX4`.**
  - Added safe (`#![forbid(unsafe_code)]`), allocation-free `std`-gated batching
    in `crates/ic-slhdsa/src/batch.rs` over `ic_hash::KeccakX8` (AVX-512) and
    `ic_hash::KeccakX4` (AVX2) for `wots_pk_gen`, constant-time `cmov`
    `wots_sign`, `xmss_node`, fused `xmss_sign_and_root`, 16/8/4-leaf
    `fors_node`, LPT-scheduled `wots_pk_from_sig`, and batched
    `fors_pk_from_sig`, with `Zeroizing` secret buffers and `vregs::Wipe`
    guards verified on both AVX-512 and AVX2 (`--cfg ic_no_avx512`).
  - Controlled interleaved A/B medians on AMD Ryzen 9 9900X (`Scalar -> X4 / X8`,
    byte-identical keys and signatures asserted across all 6 SHAKE sets and all
    274 NIST ACVP cases with `IC_SLOW_SLH_DSA=1`):
    - `slh-dsa-shake-128f`: keygen `1.004 -> 0.269 / 0.172 ms` (`3.74x / 5.85x`),
      sign `29.460 -> 6.832 / 4.383 ms` (`4.31x / 6.72x`), verify
      `1.863 -> 0.489 / 0.358 ms` (`3.81x / 5.21x`).
    - `slh-dsa-shake-192f`: keygen `1.877 -> 0.399 / 0.258 ms` (`4.71x / 7.27x`),
      sign `52.966 -> 12.997 / 8.115 ms` (`4.08x / 6.53x`), verify
      `2.684 -> 0.736 / 0.534 ms` (`3.65x / 5.02x`).
    - `slh-dsa-shake-256f`: keygen `5.362 -> 1.103 / 0.711 ms` (`4.86x / 7.54x`),
      sign `103.032 -> 24.924 / 16.388 ms` (`4.13x / 6.29x`), verify
      `2.757 -> 0.734 / 0.537 ms` (`3.76x / 5.13x`).
    - `slh-dsa-shake-128s`: keygen `91.595 -> 19.710 / 12.048 ms` (`4.65x / 7.60x`),
      sign `595.433 -> 141.430 / 90.316 ms` (`4.21x / 6.59x`), verify
      `0.476 -> 0.156 / 0.106 ms` (`3.06x / 4.48x`).

### Android emulator verification

- **Android 16 QPR2 (API 36.1) emulator re-verification (`docs/PLATFORMS.md`):**
  re-verified the Wave 1 changes (`integrate-0.10a` `7e22baa`) on the API 36.1
  x86_64 emulator (`rustc 1.100.0`, NDK r27c API 21) with zero failures and no
  code defects:
  - Native `x86_64-linux-android`: `ic selftest` 159/159 + integrity,
    `android_uses_the_system_call`, `cold_tables`, 124 test binaries
    (**2,285 passed, 0 failed**, 51 ignored, 26 source-tree skipped, 0
    unexercised backends), plus 15 release-mode `std`/`no_std` residue and
    `stack_scrub` binaries across the five Wave 1 crates (**33 passed, 0
    failed**).
  - Translated `aarch64-linux-android` (`libndk_translation.so`, function
    evidence only): default features `ic selftest` 159/159 + integrity, 124
    test binaries (**2,110 passed, 0 failed**, 38 ignored, 26 source-tree
    skipped); `aarch64-crypto` on `ic-core`/`ic-cipher`/`ic-hash`/`ic-fips`
    10 test binaries (**308 passed, 0 failed**, `AT_HWCAP = 0x19b`, ARMv8 AES
    and PMULL GHASH exercised, SHA-2 and DIT absent). No physical phone or
    native arm64 Android CPU has been tested; iOS remains build-and-gate-only.
- **Waves 2-4 re-verification (`integrate-0.10d` `77d2d5f`)** found three
  residue defects on System V AMD64, fixed here (`docs/PLATFORMS.md`):
  - `ic-cipher`: the AES-NI CTR paths (`ctr_be_xor`, `ctr_le32_xor`,
    `ctr32_xor`, `ctr32_xor_enc`) spilled counter-block words to dead stack
    across `ctr_run`'s tail copy; the closure now reads the counter itself.
  - `ic-hpke`: `Context` is `#[repr(C)]`, public `seq`/`suite`/`kdf` first
    and the cipher 32-byte aligned after them, so `Result<Context, Error>`'s
    `Error` overlay no longer lands on, and spills, the ChaCha20-Poly1305 key.
  - `ic-cipher` test harness: the AES-NI vector-residue test no longer
    captures outputs through emulated TLS.
  - After the fixes: native `x86_64-linux-android` 124 binaries (**2,309
    passed, 0 failed**) plus 20 release residue/stack-scrub binaries (**95
    passed, 0 failed**); translated `aarch64-linux-android` 124 binaries
    (**2,133 passed, 0 failed**) and `aarch64-crypto` 10 binaries (**308
    passed, 0 failed**).

## 0.9.0

### Added

- **`ic-core::codec`: constant-time Base64url (`RFC 4648 §5`), padded and
  unpadded.** Added `base64url_encoded_len`, `base64url_encoded_len_nopad`,
  `base64url_encode`, `base64url_encode_nopad`, `base64url_decode`,
  `base64url_decode_nopad`, and the `alloc`/`std` helpers `b64url`,
  `b64url_nopad`, `unb64url`, and `unb64url_nopad`. Implemented with zero
  lookup tables and zero secret-dependent branches, enforcing strict RFC 4648
  §3.5 canonical trailing zero bits and wiping the output buffer on any decode
  error; audited across all compiled-code CT targets via `ct_base64url_encode`,
  `ct_base64url_decode`, `ct_base64url_encode_nopad`, and
  `ct_base64url_decode_nopad` in `scripts/check-ct.py`.
- **`ic-json`: `ic_core::Zeroize` for `Json` and `parse_strict`.** `Json` now
  implements `ic_core::Zeroize` (enabling `ic_core::Zeroizing<Json>`) while
  keeping `#![forbid(unsafe_code)]` and zero third-party dependencies, wiping
  string values and object keys in place via `ic_core::Zeroize` on their byte
  buffers. `parse_strict` rejects duplicate object keys at any nesting depth
  (after JSON string unescaping) and rejects unpaired UTF-16 surrogates while
  accepting valid surrogate pairs; `parse` remains backwards-compatible and no
  longer underflows on a high surrogate followed by a non-low `\u` escape.
- **`ic_ec`: FIPS 186-5 Appendix A.2.2 EC key generation with pairwise
  consistency tests on all six NIST prime-curve types.**
  Added `generate<R: RandomSource + ?Sized>(rng, private_out, public_out)` to
  `EcdsaP256Sha256`, `EcdsaP384Sha384`, `EcdsaP521Sha512`, `EcdhP256`,
  `EcdhP384`, and `EcdhP521`. Each method checks `ic_core::module::operational`,
  rejection-samples a uniform private scalar onto `[1, n - 1]` with a bounded
  64-attempt cap, masks P-521's seven unused top bits, runs a constant-time
  range check and wipes rejected candidates on every iteration, executes the
  FIPS 140-3 §10.3.A.2 pairwise consistency test inside
  `ic_core::module::conditional_self_test` (deterministic RFC 6979 sign/verify
  for ECDSA; public-key recomputation and constant-time comparison for ECDH),
  wipes both output buffers on any failure, and scrubs the stack under `std`
  while working in `no_std` with zero heap allocation.
- **Docs & citations:** cited RFC 9802 alongside RFC 9708 for HSS/LMS X.509
  SPKI encoding in `ic-pkix`, `ic-sig`, and `ironcrypto` signature tests, and
  updated stale `TEST_COUNT` references in `README.md` to `159`.
- **`ic_mldsa`: `PreparedVerifyingKey` for ML-DSA-44, -65, and -87.**
  `ic_mldsa::{sign44, sign, sign87}::PreparedVerifyingKey` (re-exported at the
  top level as `MlDsa44PreparedVerifyingKey`, `MlDsa65PreparedVerifyingKey`,
  and `MlDsa87PreparedVerifyingKey`, and through `ironcrypto::mldsa`) caches
  the decoded public key, `tr = H(pk, 64)`, `NTT(t1 * 2^d)`, and under `std`
  the pre-expanded NTT matrix `A` (`new`); `new_streamed` (available in
  `no_std` and zero-allocation builds) caches `tr` and `t1` while streaming `A`
  from `rho`. Exposes `verify`, `verify_prehash`, `verify_mu`, `mu`, and `tr`,
  and agrees with the unprepared functions on every ACVP and Wycheproof case.
- **`ic_mldsa`: `PreparedSigningKey` for ML-DSA-44, -65, and -87.**
  `ic_mldsa::{sign44, sign, sign87}::PreparedSigningKey` (re-exported at the
  top level as `MlDsa44PreparedSigningKey`, `MlDsa65PreparedSigningKey`, and
  `MlDsa87PreparedSigningKey`, and through `ironcrypto::mldsa`) validates `sk`
  in constant time and caches `K`, `tr`, `NTT(s1)`, `NTT(s2)`, `NTT(t0)`, and
  under `std` the pre-expanded NTT matrix `A` (`new`); `new_streamed`
  allocates nothing and streams `A` from `rho`. Exposes `sign`,
  `sign_deterministic`, `sign_prehash`, `sign_mu`, and `tr` with zero
  per-signature heap allocations, redacted `Debug`, no `Clone`/`Copy`,
  `Zeroize` on `Drop` and error paths, `WipedSlot` construction, MCDT and
  vector-register guards, and `std` stack scrubbing. Verified byte-for-byte
  against all NIST ACVP and Wycheproof signing vectors plus `no_std` residue
  and `Drop`-wipe tests.
- **`ic-hpke`: `MLKEM768-P256` hybrid KEM (`ic_hpke::mlkem768_p256`)** per
  `draft-irtf-cfrg-concrete-hybrid-kems-04` §4.1 and §3.1.1 (`RandomScalar`
  4-chunk rejection sampling over P-256), with SHA3-256 C2PRI combiner,
  all 10 Appendix B.1 test vectors, ontology entry (`mlkem768-p256`), CAST,
  and `no_std` residue and stack-scrub checks.
- **`ic-hpke::pq`: `MLKEM768-P256` (`0x0050`), `ML-KEM-768` (`0x0041`), and
  `ML-KEM-512` (`0x0040`) suites, plus PSK mode across all six PQ/hybrid
  KEMs** (`setup_sender_psk{,_derand}`, `setup_receiver_psk`,
  `seal_psk{,_in_place}`, `open_psk{,_in_place}`), verified against
  `draft-ietf-hpke-pq-05` Appendices A.1–A.6 end to end and A.11–A.13 KEM
  halves, with ontology entries (`hpke-mlkem768-p256`, `hpke-ml-kem-768`,
  `hpke-ml-kem-512`) and CASTs. Default recommendations remain unchanged
  (`hpke-mlkem1024-p384` primary, `hpke-x-wing` fallback; lattice-alone
  suites are never recommended).
- **`ic-hpke`: RFC 9180 PSK, Auth, and AuthPSK modes on DHKEM(X25519),
  DHKEM(P-256), and DHKEM(P-384)** (`setup_sender_{psk,auth,auth_psk}`,
  `setup_sender_{psk,auth,auth_psk}_with_ephemeral`,
  `setup_receiver_{psk,auth,auth_psk}`, and `DhPrivate` external-key
  adapters `setup_receiver_{psk,auth,auth_psk}_with`), enforcing RFC 9180
  §7.2.1's 32-byte PSK floor and non-empty `psk_id`, verified against 18
  official CFRG mode 1/2/3 vectors and an independent RFC 9180 transcription
  for P-384.

### Changed

- **`scripts/check.sh` release residue gating:** wired `ic-mac` and `ic-mldsa`
  `no_std_residue` tests (both `--no-default-features` and `std`),
  `ic-cipher`'s x86-64 release dead-stack tests
  (`aes::tests::keying_in_place_leaves_no_round_key_in_dead_stack` and
  `gcm::tests::filling_the_powers_leaves_none_of_them_in_dead_stack`), and
  `ic-mlkem`'s release `stack_scrub` (exercising its 64 KiB deep release window
  on `keygen_deterministic`) into the `-- no_std residue, release` gate.
- **`docs/FIPS.md`, `docs/CONSTANT_TIME.md`, and `scripts/check-ct.py`:**
  refreshed CAST counts (`159` default / `96` approved-only), added six Wave 2/3
  compiled-code CT probes (`ct_f51x4_mul_base_dual`, `ct_p521_ifma_mul4`,
  `ct_p521_ifma_select`, `ct_p521_ifma_mul_scalar`, `ct_p521_adx_scan_affine`
  also in `STACK_CLEAN`, and `ct_p521_digits6` on all 64-bit targets — bringing
  the gate to `1,121` checks across 9 targets plus 5 x86-64 feature-build
  checks), vector/rule provenance for NIST EC key generation and ML-DSA
  `PreparedVerifyingKey`/`PreparedSigningKey`, and constant-time/residue
  documentation for Base64url, AVX2+BMI2 SHA-512/HMAC (`hmac_outer_bmi2` and
  debug stack scrubs), ML-DSA `PreparedSigningKey` / `finalize_xof_in_place`,
  NIST EC `generate`, Wave 3 EC/IFMA kernels (`f51x4::mul_base_dual`,
  `p521_58::ifma`, P-521 fixed-base scan/recoding, and `ed25519` half-size
  verification), and `safegcd::invert_448`.

### Performance

- **`ic_ec`: faster X25519 public-key derivation, Ed25519 signing and
  verification, and P-521 ECDH.**
  - **X25519 public key & Ed25519 signing:** added an 8-lane AVX-512 IFMA
    dual-accumulator radix-16 basepoint multiplication (`f51x4::mul_base_dual`
    in `zmm0..zmm15` backed by zero-allocation `.bss` `StaticWindows`),
    stack-buffered short-input (`<= 256` B) one-shot `Sha512::digest` in
    `ed25519::hash_to_scalar`, and round-0/round-9 specialization in
    `fe64::inv` (`Fe64::invert`).
  - **Ed25519 verification:** added Lehmer-accelerated half-size scalar
    reduction modulo `8 * L` (requiring odd `v0` so cofactorless RFC 8032
    torsion semantics on `R` and `A` stay exact, falling back to 256-bit
    `double_mul` on rare inputs), static zero-allocation `2^128 * B` odd
    multiples, 4-scalar ~128-bit `quad_mul` across IFMA (`vector`), ADX
    (`fast`), and portable paths, IFMA `has_small_order`, and paired
    decompression in `check_one_shot`.
  - **P-521 ECDH (`p521_58::ifma`):** added constant-time four-lane AVX-512
    IFMA variable-base scalar multiplication over 11x52-bit Mersenne-folded
    limbs (`mul4_asm` in `ymm0..ymm15`, zero spills, out-of-line `sysv64`
    point kernels), using three-round homogeneous projective doubling
    (`dbl-2007-bl`) and four-round full projective addition (`add-1998-cmo-2`)
    with AVX2 constant-time window scan, `ic_core::mcdt::Guard`,
    `ic_core::vregs::Wipe`, and full stack buffer zeroization (keeping
    `mul_scalar_bytes` out of line so `no_std` ECDSA residue stays clear).
- **`ic_ec`: faster P-521 fixed-base multiplication, Ed448/X448 field
  inversion and verification, and P-256/P-384 ECDSA verification.**
  - **P-521 signing and public-key derivation:** added constant-time AVX2/SSE2
    affine table scans (`P521::scan_affine`), canonical 87-digit 6-bit recoding
    (`digits6_p521`), and a `P521::table_mul_fast` MULX/ADX path running 86
    L1I-resident `p521_add_affine` steps with digit-tracked `acc_inf` plus one
    complete final addition (and a 58-bit portable fallback on non-ADX 64-bit).
  - **Ed448 and X448:** added constant-time Bernstein-Yang divsteps inversion
    (`safegcd::invert_448`, 21 batches of 62 divsteps) for 64-bit GF(2^448 -
    2^224 - 1), compressed-`lhs` verification on 64-bit Ed448 (decoding `R`
    only on mismatch to preserve error classification), direct MSB-down
    `is_canonical` checks, and a static `OnceLock` wNAF-9 basepoint table
    (24 KiB) with wNAF-6 `P` multiples in `ed448::adx::double_mul_vartime`.
  - **P-256 and P-384 verification:** added public-input decoding
    (`Field::from_bytes_public` and `Curve::{field,scalar}_from_slice_public`)
    skipping secret stack scrubs on public keys and signatures, removed
    redundant Montgomery reductions in `ecdsa::verify_digest` / `r_plus_n` /
    `is_high_s`, widened static verification generator tables (`G_WIDTH = 10`
    on P-256, `9` on P-384), and switched `ifma::joint_vartime` to compact
    non-zero wNAF event lists, uninitialized spill/table buffers, and
    branchless sign masks.
- **`ic_cipher`: lighter AES-GCM key setup and drop on x86-64.**
  `Aes128Gcm`, `Aes192Gcm`, and `Aes256Gcm` now expand only the forward
  (encryption) AES-NI round keys (`EncKeys`, skipping `AESIMC` and decryption
  round-key storage), consolidate vector-register clearing to one
  `ic_core::vregs::Wipe` guard per construction, compact `HashKey` from 1600 B
  to 1216 B (`powers[8]` + `h16` alongside the 32-entry twisted/Karatsuba
  tables), compute the initial `H^1..H^8` doubling tree in registers, and fill
  the 32-block GHASH tier immediately on a single `>= 8 KiB` message while
  keeping per-message key setup fast for 64 B and 1 KiB messages.
- **`ic_mlkem`: overlapped `H(ek)` in key generation and faster
  `ByteEncode_12`.** On CPUs with parallel Keccak (`KeccakX8`/`KeccakX4`),
  `keygen_deterministic` now overlaps `H(ek) = SHA3-256(ek)` with matrix `A`
  and noise sampling in one schedule (ordering row 0 of `A`, `s`, and `e[0]`
  first so `H(ek)` starts on the earliest permutation and parks cleanly if a
  later row waits on `SampleNTT`). `byte_encode(_, 12, _)` now packs eight
  12-bit fields via 64- and 32-bit integer shifts without `u128` temporaries,
  and key generation normalizes owned `t` and `s` polynomials in place.
- **`ic_hash`, `ic_mac`: lower small-input fixed overhead for SHA-3/SHAKE,
  SHA-512/384, and HMAC-SHA-512.**
  - SHA-3 and SHAKE one-shot `digest`/`xof_unchecked` now absorb and pad
    directly into a `Zeroizing<[u64; 25]>` state with whole-lane XORs and
    fixed-width 8-byte lane loads, avoiding `Sponge` struct overhead and
    by-value state moves on finalization; added `finalize_xof_in_place` for
    zero-move in-place XOF squeezing (used in `ic_mldsa` to eliminate
    `no_std` SHAKE dead-stack residue).
  - SHA-512/384 one-shot `digest` on x86-64 AVX2+BMI2 now runs a
    four-`ymm` register-ring schedule with in-register tail padding (`< 112` B
    needs zero message-schedule stack buffer; `>= 112` B pairs odd blocks and
    two-block tails through `two_blocks_ymm!`).
  - `HmacSha384`, `HmacSha512`, `HmacSha512_256`, and `HmacSha512_224` now
    route one-shot `mac` and `finalize`/`finalize_into` through AVX2+BMI2
    paired-block compression with in-register `opad` derivation and outer-block
    assembly, verified by release `no_std` dead-stack residue tests.

### Android emulator execution and fixes

- Executed IronCrypto's full workspace test suite (including Wave 1 and
  Wave 2 additions across all 26 crates) on an Android 16 QPR2 (API 36.1)
  x86_64 emulator (`sdk_gphone64_x86_64`, kernel `6.12.38-android16`, host
  `AMD Ryzen 9 9900X`, NDK r27c linking at API 21), both natively for
  `x86_64-linux-android` and translated via `libndk_translation.so` for
  `aarch64-linux-android` (`docs/PLATFORMS.md`):
  - `x86_64-linux-android` (native): `ic selftest` 159/159 + integrity check
    passed, `ic capabilities` reported `hardware-accelerated`
    (`fips-validated: false`),
    `ic_core::entropy::tests::android_uses_the_system_call` passed
    (`getrandom(2)` through `syscall(2)`), and all 124 test binaries across
    all 26 crates passed (2,264 passed, 0 failed, 49 ignored, 26 host
    source-tree tests skipped; `cold_tables` exited 0; 0 unexercised
    backends).
  - `aarch64-linux-android` (translated via `libndk_translation.so`,
    function evidence only): with default features, `ic selftest` 159/159 +
    integrity check passed, `ic capabilities` reported
    `portable-constant-time` (`fips-validated: false`),
    `android_uses_the_system_call` passed, and all 124 test binaries passed
    (2,099 passed, 0 failed, 37 ignored, 26 host source-tree tests skipped;
    `cold_tables` exited 0). With
    `--features ic-cipher/aarch64-crypto,ic-hash/aarch64-crypto` on
    `ic-core`, `ic-cipher`, `ic-hash`, and `ic-fips`, `ic selftest` 159/159
    passed, `ic capabilities` reported `hardware-accelerated`, and all 10
    test binaries passed (308 passed, 0 failed, 3 ignored, 1 skipped):
    `libndk_translation.so` advertised `AT_HWCAP = 0x19b` (`AES`, `PMULL`),
    so ARMv8 AES and PMULL GHASH executed and passed, whereas `FEAT_SHA2`,
    `FEAT_SHA512`, and `FEAT_DIT` were not advertised (ARMv8 SHA-2 fell back
    to portable and `PSTATE.DIT` was inert).
  - No physical phone was tested, no timing was measured on a phone, and
    iOS targets remain build-and-gate-only.
- `ic-core`: rewrote `<[u8] as Zeroize>::zeroize` with an indexed loop over
  8-byte volatile stores instead of `chunks_exact_mut(8)`. In unoptimised
  builds, `ChunksExactMut::into_remainder` moved the 40-byte iterator via
  `memcpy`, and Android bionic's 40-byte `memcpy` loaded `chunk_size = 8`
  into `xmm2[1]` when a wipe ran on drop after `vregs::Wipe`.
- `ic-cipher`: added outer `ic_core::vregs::Wipe` guards to `ccm_seal`,
  `ccm_open`, `Ocb::seal`, and `Ocb::open` so post-block-cipher tag masking
  and verification leave no vector register residue (matching `gcm`,
  `gcm_siv`, and `siv`).
- `ic-ec`, `ic-kdf`: updated the Ed25519, X25519, and Argon2
  `vregs::residue_after` tests to return their outputs via the `ctx`
  pointer rather than writing `std::thread_local!` after the crypto call,
  avoiding Android API 21 emulated-TLS (`pthread_getspecific`) residue in
  `xmm2[1]`.
- `ic-mldsa`: added outer `ic_core::vregs::Wipe` guards to
  `PreparedSigningKey::new` and `new_streamed`, and updated
  `sign::tests::operations_leave_no_vector_residue` to inspect the returned
  `Result<PreparedSigningKey, Error>` in place rather than moving the
  ~17 KiB key through `.unwrap()` after `new` returns (which triggered
  bionic's SSE `memcpy` on Android and refilled `xmm0`/`xmm1`/`xmm5`/`xmm6`/
  `xmm7` with secret NTT coefficients).
- `ic-kdf`, `ic-mldsa`, `ic-mlkem`: made the bundled SSH (`ssh.rsp`),
  IronProof NTT reference, and `ic-mldsa` `prepared_signing_vectors` tests
  honour `IC_TEST_VECTORS` so they execute on Android rather than requiring
  `CARGO_MANIFEST_DIR`.
- `scripts/android-test.sh`: fixed Windows Git Bash path conversion for
  `adb`, Python CRLF handling on Windows, `adb shell` stdin consumption that
  cut off the test binary loop after the first binary, unique per-binary log
  filenames, API `sdk_full` reporting, `--show-output` so unexercised
  backend notices are counted, and populated the 26 empirically observed
  host source-tree skips.

## 0.8.0

### For reviewers: constant-time audit rule changes

What `scripts/check-ct.py` allows or requires that it did not in 0.7.0.
On x86-64 and aarch64 each excuse counts against a per-probe ceiling, zero
where none is listed; `test-check-ct.py` tests each rule both ways.

- **"cpu-feature dispatch"** (new, x86-64) excuses a conditional branch in
  a body that takes no input: its only memory operand is the CPUID cache,
  it pushes and pops only the stack-alignment pair, it calls only bodies in
  the same file that take none either, and it reads no argument register
  before writing it. Only `ct_vregs_wipe`, up to 21.
- **"stack copy"** (new, x86-64) excuses a call to `memcpy` or `memset`
  whose length is an immediate in the call's block and whose addresses are
  the stack pointer plus constants on every path (for `memset`, a zero
  value). Only the five whole NIST multiplications that list it, up to
  between 1 and 42 each.
- **"spilled counters"** (new, part of "counter loop", x86-64): a loop
  counter the compiler keeps in one stack slot across calls and reloads
  counts, where a dataflow over the loop shows the register holds it at the
  compare and on every back edge; any other store to the slot by the stack
  pointer and an offset loses it. A one-operand `mul` or `imul` reading the
  slot is a read, not a store. It counts against "counter loop"'s
  ceilings, which only the probes that list them have. The dataflow may
  also start from the slot: no register holding the counter on entry to
  the loop, the slot holding it, and every back edge holding it there
  again; and a store from any register that holds the counter, such as
  one reloaded from the slot, keeps the slot. That is the shape of
  `ct_sha512_avx2_bmi2_compress2`'s second loop, which reloads its offset
  into a free register for each address.
- **"counter loop"** (stricter, x86-64) now requires a constant (or
  argument-register) start and bound, and refuses slots whose address
  escapes. On every edge into the loop the counter, in its register or its
  slot, and a two-register `cmp`'s other register, must be made from
  constants, or from a probe parameter named in `X86_PUBLIC_ARGUMENTS`
  (only `exp_bits` of the three IFMA exponentiation probes), or in a callee
  from what every call reaching it passes; a load, a call's result, a
  register the caller left, or flags from these, is refused. A forward
  dataflow over each body places every store, indexed or through another
  register, a counted loop's stores between its pointer's start and end,
  an exchange in both operands, and an in-file callee's stores through the
  addresses it is passed. Nothing in the library was found to
  exploit the gaps; no probe's excused counts changed (docs/CONSTANT_TIME.md,
  "The counter's start and bound, for reviewers").
- **`X86_PUBLIC_ARGUMENTS` names a stack parameter** (wider, x86-64), as
  its eight bytes on entry (`8(%rsp)`): `exp_bits` of
  `ct_rsa_ifma_pow2_1024`, its seventh parameter, bits(p) + 64 in the
  private operation, and the same of `ct_rsa_ifma_pow2_1536` and
  `ct_rsa_ifma_pow2_2048`, the only such entries. A call or tail jump passes public
  stack slots on as its callee's stack arguments, united over the calls. An
  escaped address below the return address, in the function's own frame,
  no longer counts against a stack argument; any other escape still does.
  Other probes' excused counts are unchanged (docs/CONSTANT_TIME.md, "A
  public parameter on the stack").
- **`STACK_CLEAN`** (new, then stricter) requires the listed probes -- the
  four NIST selects and the three vector scans the multiplications pass
  their masks to -- to leave zeros wherever they stored in their frames,
  on x86-64 and aarch64, following calls; saved callee-saved registers,
  stack addresses and immediates are exempt, and a stack address passed to
  a call, or a store it cannot place, fails. On x86-64 arithmetic into the
  frame now counts as a store and never a clear, and an index without a
  scale as an index.
- **`P384_FIELD`** (new) requires four probes, `ct_p384_field_add`, `_sub`,
  `_mul` and `_square`, on the 64-bit targets only. The product and square
  may each have one counter loop, on x86-64 and aarch64.
- **Vector sign-mask moves** (new, x86-64) are rejected in every probe and
  everything it calls, with no excuse: `movmskps`, `movmskpd`, `pmovmskb`
  and their VEX forms. docs/CONSTANT_TIME.md already said no probe had one;
  `ct_p256_mul_scalar_generic` had two, where LLVM tested the final complete
  addition's `h` and `r` for zero in SSE2, and the BMI2+ADX build's
  `ct_p256_mul_scalar`, `ct_p384_mul_scalar` and `ct_p256_ifma_mul_scalar`
  had six more. The NIST fields' `is_zero` and `zero_mask` now put each
  word and their OR behind register barriers, so the tests are `or` chains
  in general registers. Results are unchanged; ECDSA and ECDH timings are at
  parity.

### Breaking

- **`ic_cipher::aes::{portable, bitslice, x86, aarch64}` are no longer
  public.** They were the per-CPU AES kernels, and a caller could use them
  to skip what the dispatching types do around them: the CPU-feature check,
  the DIT guard on aarch64, and the register clearing the kernels leave to
  their callers. Use `ic_cipher::aes::{Aes128, Aes192, Aes256}` (also at
  `ic_cipher::{Aes128, Aes192, Aes256}`), which choose the backend once per
  key; `ic_cipher::aes::active_backend()` still says which one.
  `ic_cipher::aes::BLOCK_LEN` stays. The `ct-probes` feature's
  `#[doc(hidden)]` wrappers, which `scripts/ct-audit` reads, are unchanged.
- **`ic_ontology::Class` gains `SignedMessage`** (`signed-message`), for
  `cose-sign1` and `rfc3161-tst`. `Class` is not `#[non_exhaustive]`, so an
  exhaustive `match` on it outside `ic-ontology` needs a new arm.

### Added

- **`ic_sig::tsp`: RFC 3161 time-stamp tokens, verified.** For C2PA's
  `sigTst2` and anything else that carries a TSA's token; the caller fetches
  the token, and nothing here touches the network. `ic_pkix::tsp` reads a
  `TimeStampToken` -- CMS `SignedData` (RFC 5652) over a `TSTInfo` -- in
  strict DER without allocating: one `SignerInfo`, signed attributes in DER
  order with `content-type`, `message-digest` and a signing-certificate
  attribute, each type once, a `genTime` held to RFC 3161 section 2.4.2,
  `ordering` not written as its default, no critical `TSTInfo` extension,
  and the few certificate fields a token refers to (`tsp::Certificate`).
  `ic_sig::tsp::verify` and `verify_imprint` check the imprint over the
  caller's data, `content-type` and `message-digest` against the content,
  the certificate against the `SignerInfo` and the first `ESSCertIDv2` (RFC
  5035, RFC 5816), by hash and by issuer and serial number where given, and
  the signature: ECDSA on P-256, P-384 and P-521, RSA PKCS#1 v1.5 and
  RSASSA-PSS, and Ed25519 (RFC 8419), each held to its digest algorithm.
  `Verified` gives `gen_time`, `serial`, `policy`, `tsa_cert_der`, `nonce`
  and `accuracy`. The certificate comes from the token or from
  `VerifyOptions::tsa_certificate`; its chain is the caller's to validate,
  and `check_time_stamping_eku` checks RFC 3161 section 2.3's critical,
  sole id-kp-timeStamping. SHA-1 is not implemented, so a SHA-1 imprint, and
  a token identifying its certificate only by RFC 2634's `ESSCertID`, are
  `Unsupported`. `ic_sig::cose` adds `c2pa_timestamp_to_be_signed`,
  `sig_tst2_tokens` and `verify_sig_tst2`, for C2PA 2.2 section 10.3.2.5's
  v2 time-stamps over a COSE_Sign1's countersignature structure, and
  `Sign1::signature_encoded`. `verify_sig_tst2` succeeds only with at least
  one verified token: a message without `sigTst2` is `InvalidParameter`, and
  a `sigTst2` in the protected header, where C2PA does not put it, is
  refused rather than passed over; where a time-stamp is optional, ask
  `sig_tst2_tokens` first. `ic_pkix::der` gains `Reader::any`,
  `expect_element`, `integer_bytes` and `check_set_of_order`. RFC 3161
  publishes no token: checked against tokens OpenSSL 3.5.9 issued
  (`scripts/gen_tst_vectors.py`, `testvectors/rfc3161-tst.json`), read field
  for field as OpenSSL reads them, and against a C2PA v2 time-stamp whose
  countersignature structure the script built independently. Ontology entry
  `rfc3161-tst` (class `signed-message`); standards RFC 3161, 5816, 5035 and
  5652 added. A CAST over one of those tokens, so `TEST_COUNT` is 155, 96
  approved-only, and both integrity tags are new.

- **`ic_sig::cose`: COSE_Sign1 (RFC 9052), signed and verified.** For
  C2PA manifests: `sign1` and `sign1_detached` sign through any
  `ic_core::sig::Signer` with the certificate chain in a protected `x5chain`
  (label 33, RFC 9360); `Sign1Builder` adds headers under integer or text
  labels, byte-string or CBOR values (C2PA's `sigTst2`), a `kid` and
  external data. `verify1` takes a key and `verify1_with` a resolver that
  picks one from the headers; `Verified` gives the algorithm, `kid`,
  `x5chain` as DER slices and both header maps. ES256, ES384 (the default),
  ES512 as `r || s` (RFC 9053), PS256, PS384 and PS512 with hash-length
  salts and 2048-bit keys at least (RFC 8230), EdDSA (-8) as Ed25519 and RFC
  9864's Ed25519 (-19). `ic_sig::cose::cbor` is a minimal RFC 8949 section
  4.2.1 core deterministic encoder and a reader of well-formed CBOR that
  refuses indefinite lengths, duplicate map keys (compared as values),
  nesting past 16 levels and trailing bytes. A received message need not be
  deterministic: the protected header is hashed as the bytes received, so
  unsorted maps and long heads are accepted in either header unless
  `VerifyOptions::require_canonical` is set. Verification also refuses an unprotected `alg`, an `alg`
  the key is not for, a label in both buckets and a `crit` it does not
  understand. It does not validate the chain. Checked against RFC 9052
  appendix C.2.1 and against messages from an independent Python
  implementation (`scripts/gen_cose_vectors.py`, `testvectors/cose-sign1.json`),
  Ed25519 byte for byte. Ontology entry `cose-sign1` in a new class
  `signed-message`, so `sign-data` recommendations are unchanged; standards
  RFC 9052, 9053, 8230, 9360, 9864 and 8949 added. A CAST over appendix
  C.2.1, so `TEST_COUNT` is 154, 95 approved-only, and both integrity tags
  are new. `ic-sig` now uses `alloc`, for this module only.

- **`ic_cipher::WindowedOpener`: a `Sealer`'s receiver for datagrams.**
  `Opener` refuses any counter at or below the last it opened, which drops
  good packets when UDP reorders them. `WindowedOpener<A, WORDS = 32>` keeps
  RFC 4303 section 3.4.3's anti-replay window as RFC 6479's ring bitmap: each
  counter opens at most once, in any order, within the `(WORDS - 1) * 64`
  counters ending at the highest accepted (1984 by default, WireGuard's size;
  `WORDS = 3` gives 128). The window is checked from the public counter
  before the AEAD runs and changed only after it authenticates, so a forgery
  neither slides the window nor uses up its counter. `open` takes the
  sealer's whole nonce; `open_counter` takes the counter alone, for a
  datagram that carries just those eight bytes, and builds the nonce from the
  receiver's own fixed field, so the counter is authenticated as part of the
  nonce. `sealer::counter_of` reads it from a nonce. The last counter value
  is refused as `Sealer` refuses it. One opener per key: the sealer
  documentation shows a rekey starting a new one at counter 0 and keeping the
  previous key's opener, window and all, through a grace period. No vectors
  exist for a replay window; tests check the rule at both edges, across
  jumps, at exhaustion and across epochs, pair it with `Sealer` under all
  twelve AEADs a sealer takes, and compare it over random traffic with a
  reference that is only a set of accepted counters and their maximum. The
  `no-nonce-reuse` rule now names it for datagrams.
  `would_accept(counter)` answers whether the window would let a counter
  through, without authenticating anything or changing state, so a caller can
  tell a replay or stale counter from a forgery in its diagnostics, or drop
  one before the AEAD; `true` is not authenticity. The open functions run the
  same check, and their errors stay `AuthenticationFailed` whichever failed.

- **Finite-field Diffie-Hellman over the RFC 3526 MODP groups**,
  MODP-2048 to MODP-8192 (groups 14 to 18), as
  `ic_rsa::{Modp2048, Modp3072, Modp4096, Modp6144, Modp8192}` beside the
  RFC 7919 groups, with the same API (`KeyAgreement`, `generate_key_pair`,
  `validate_public_key`), the same constant-time exponentiation and stack
  scrub, the same peer-key checks (`2 <= y <= p - 2` and `y^q = 1`) and the
  same private-key lengths by size (32 to 64 bytes, twice SP 800-56A Rev. 3
  appendix D's strength). They are what SSH's
  `diffie-hellman-group14-sha256` (RFC 9142's MUST), `group16-sha512` and
  `group18-sha512` use, and SP 800-56A appendix D approves them. The primes
  are copied from RFC 3526's text and re-derived from its formula with `pi`,
  in Python and in a Rust test, and are safe primes. MODP-2048 is checked
  against NIST's ACVP `safePrimes` key-generation and key-verification
  samples (13 cases); NIST publishes no MODP shared secret, so agreement,
  and the four wider groups, are checked against CPython's own `pow`
  (`scripts/gen_modp_vectors.py`), a cross-check rather than a published
  vector (docs/FIPS.md). Five CASTs (`modp-2048` with the ACVP values, the
  others pairwise): `TEST_COUNT` 153, 94 approved-only, both integrity tags
  recomputed. Ontology entries `modp-2048` to `modp-8192` (aliases
  `group14` and so on), approved, with RFC 3526 as a new standard;
  `ffdh-named-groups-only` now names both RFCs.
- **HPKE with post-quantum and hybrid KEMs** (`ic_hpke::pq`), from
  draft-ietf-hpke-pq-05, an Internet-Draft, not an RFC: base mode with KEM
  0x0051 MLKEM1024-P384, 0x0042 ML-KEM-1024 and 0x647A X-Wing, over RFC
  9180's key schedule with HKDF-SHA256 or HKDF-SHA384 and the existing AEADs.
  `Suite::CNSA` is MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM. `KeyPair`
  generates from a random source, derives (`DeriveKeyPair`, SHAKE256
  LabeledDerive of draft-ietf-hpke-hpke-06 section 4.4) or loads from its
  seed (32 bytes; ML-KEM-1024's 64-byte `d || z`); `setup_sender`,
  `setup_sender_derand` and `setup_receiver` return the crate's `Context`;
  single-shot `seal_in_place`/`open_in_place`, and `seal`/`open` with `std`,
  where every failure of a message is the same `AuthenticationFailed`.
  `ic_hpke::Kdf` is now public, with `id`, `from_id` and `nh`. Checked end to
  end against the draft's appendix A.6, A.3 and A.5, every encryption and
  export on both sides, and A.13's KEM half (docs/FIPS.md). Three CASTs
  (`hpke-mlkem1024-p384`, `hpke-ml-kem-1024`, `hpke-x-wing`) and three
  ontology entries; the new intent `encrypt-to-public-key`, below, is what
  `ic recommend` answers with them. The DHKEM suites are unchanged.
- **A new intent, `encrypt-to-public-key`** (`Intent::EncryptToPublicKey`):
  encrypt a message to a recipient's public key in one shot, such as a push
  token sealed to a gateway's key. Through `recommend`, `ic recommend` and
  MCP's `crypto_recommend`, and in AGENTS.md's list. The CNSA 2.0 default,
  and `--post-quantum` or `--aes-hardware` with it, answers
  `hpke-mlkem1024-p384`, as `ic_hpke::pq::Suite::CNSA`, with its constraints
  (the SHA3-256 combiner's, serious, among them) and `hpke-x-wing` as the
  alternative; above category 3, with no alternative. Passed over, with
  reasons: RFC 9180's DHKEM suites (classical alone), HPKE with ML-KEM-1024
  alone (`no-lattice-alone`), and MLKEM1024-P384 with an AEAD keyed from its
  secret by hand (a construction of the caller's own). As for `agree-key`,
  `--compat` answers DHKEM on X25519 (`hpke-x25519-sha256`, P-256 the
  alternative), flagged not quantum-safe, and the hybrid with
  `--post-quantum`. Under `--fips` the answer is `impossible` from either
  ranking, because no HPKE suite is approved-mode; `decline_reason` says to
  build it from approved parts instead (ECDH P-384 with ML-KEM-1024, an SP
  800-56C KDF, AES-256-GCM) and have an assessor accept it. With Module-LWE
  or EC discrete logs excluded it is `impossible` too: neither post-quantum
  hybrid stands, and HPKE with ML-KEM-1024 alone, which does, is never the
  answer. The approved-only build has no HPKE suite, and answers
  `impossible`. `recommend_unchanged.txt` gains the intent's answers, marked
  as added with it.
- **Two compiled-code probes for IronProof.** `ct_vregs_wipe` constructs and
  drops `ic_core::vregs::Wipe`, the vector-register clear ML-KEM holds across
  each operation; `check-ct.py` requires every path through it to leave
  xmm0-15 zero, and every AVX-512 path zmm0-31 and k1-k7 too
  (`X86_WIPED_ALL`), excuses its branches only because it reads no input
  but the CPUID cache ("cpu-feature dispatch"), and also builds it with
  AVX-512F on for the whole build, the clear's other compiled form
  (`FEATURE_BUILDS`). `ct_fe51_add` is the portable radix-2^51 field's
  `Fe::add`, on the 64-bit targets, beside `ct_fe64_add`
  (docs/CONSTANT_TIME.md, "Two probes for IronProof").
- **Probes of P-256's portable field for IronProof.** `ct_p256_field_add`,
  `ct_p256_field_sub`, `ct_p256_field_mul` and `ct_p256_field_square` are
  `nist::p256_field`'s module functions on words below p, not its `active`
  dispatch (the assembly on x86-64), required on the 64-bit targets
  (docs/CONSTANT_TIME.md, "P-256's portable field for IronProof").
- **Probes of P-384's portable field for IronProof.** `ct_p384_field_add`,
  `ct_p384_field_sub`, `ct_p384_field_mul` and `ct_p384_field_square` are
  `p384::Fp`'s generic Montgomery operations on words below p (six 64-bit
  words, `R = 2^384`), not its `mul` and `square` (the MULX/ADX assembly on
  x86-64), required where P-256's are, on the 64-bit targets
  (docs/CONSTANT_TIME.md, "P-384's portable field for IronProof"). Tests hold
  each to `Fp`'s own operation and to arithmetic modulo p written from the
  definitions, on edges and pseudo-random words.
- **Allocation-free ML-DSA entry points.** Each of `ic_mldsa::sign44`,
  `sign` and `sign87` gains `keygen_streamed`, `sign_streamed`,
  `sign_deterministic_streamed`, `sign_prehash_streamed`,
  `sign_mu_streamed`, `verify_streamed`, `verify_prehash_streamed` and
  `verify_mu_streamed`. They take the path a build without `std` takes --
  `A` sampled where it is used, `s1`, `s2` and `y` decoded or drawn per
  use -- in every build, and allocate nothing; with `std` the default
  functions hold `A` and the secrets on the heap, which is faster. The
  bytes are the same: the ACVP keygen, siggen and external-mu vectors and
  every Wycheproof ML-DSA case run through both, a differential test
  compares every entry point over 12 keys per set, and
  `crates/ic-mldsa/tests/no_alloc.rs` counts allocations with a counting
  global allocator. A per-call choice rather than a cargo feature, which
  would be unified across a build and move every caller onto the slower
  path. With `std`, measured on x86-64 against the default functions:
  signing 3.1x (ML-DSA-44), 4.5x (-65) and 5.4x (-87) slower, verification
  1.3x, 1.9x and 2.3x, key generation 2.3x, 3.1x and 4.1x. The default
  functions are unchanged in output and, within noise, in time. The stack
  the streamed functions reach (ML-DSA-87 signing 26 KiB, key generation
  34 KiB, in a release test build) is inside the 64 KiB `STACK_SCRUB`
  their signing and key generation run under (docs/CONSTANT_TIME.md, "Where
  it is called").
- **Allocation-free signature verification by algorithm.**
  `ic_sig::verify_streamed` and `verify_spki_streamed` take the arguments
  and return the results of `verify` and `verify_spki`, and allocate
  nothing, with `std` or without, for a caller that promises no heap
  allocation while it checks a certificate chain (a TLS engine with fixed
  capacity, during a handshake). ML-DSA-44, -65 and -87, alone or as a
  composite's half, verify through `ic_mldsa`'s `verify_streamed`; with
  `std` the default `verify` allocates once or twice per ML-DSA
  verification (`A`, and the list of SHAKE streams where four or eight run
  as one). `ic_sig::composite::verify_streamed` is the same for a
  composite under a context. Every other family -- ECDSA P-256, P-384 and
  P-521, Ed25519, Ed448, RSA PKCS#1 v1.5 and PSS, HSS/LMS, SLH-DSA -- runs
  the code `verify` runs, which allocates nothing. One dispatch serves
  both, switched by a const generic that picks only ML-DSA's verifier.
  `crates/ic-sig/tests/no_alloc.rs` counts allocations per thread over
  every kind of key, a valid and a refused signature each, through both
  streamed entry points: zero for all. Every existing `ic_sig::verify`,
  `verify_spki` and `composite::verify` test (the OpenSSL, PyCA, RFC
  HSS/LMS, SLH-DSA, Ed448, composite draft-19 and Wycheproof ECDSA
  vectors, the hostile-input composite test and the crate's own) runs
  through the streamed form too and requires the same `Ok` or the same
  error.
- **A probe of P-384's whole multiplication on MULX/ADX.**
  `ct_p384_mul_scalar` is `p384_x86::mul_scalar` without its CPU check
  (`mul_scalar_unchecked`): the recoding, the public point's window, every
  digit's read, doublings and addition, the last digit's complete addition
  and the wipes. It is compiled and read only in a new `FEATURE_BUILDS`
  entry with BMI2 and ADX on for the whole build, where the field and point
  code inside it is the assembly an ADX CPU runs (`X86_ADX_BUILD`). For
  reviewers, two rules of `check-ct.py` are wider: **"stack copy"** (new)
  excuses a call to `memcpy` or `memset`, by name or through its GOT entry,
  whose length is an immediate in the call's block and whose addresses are
  the stack pointer plus constants on every path; **"counter loop"** now
  also reads a counter the compiler spills to one stack slot and reloads,
  by a dataflow over the loop. Both apply only to probes that list them,
  under ceilings (eight loops and twenty copies here); the excused counts
  of the 264 default-build probes are unchanged. `test-check-ct.py` tests
  each rule both ways (docs/CONSTANT_TIME.md, "P-384's whole multiplication
  on MULX/ADX, probed").
- **Probes of the NIST curves' other whole multiplications.**
  `ct_p256_mul_scalar` is P-256's on MULX/ADX without its CPU check
  (`p256_x86::mul_scalar_unchecked`); `ct_p256_ifma_mul_scalar` and
  `ct_p384_ifma_mul_scalar` are the AVX-512 IFMA ones inside their MCDT
  guard (`ifma::mul_scalar_unguarded`), with the vector clear. All three
  are read in the BMI2+ADX build beside `ct_p384_mul_scalar`: IFMA is chosen
  at run time on any build, but the `Fp` arithmetic inside is chosen by
  `has_adx`. `ct_p256_mul_scalar_generic` and `ct_p384_mul_scalar_generic`
  are the generic windowed multiplication (`Point::mul_scalar_generic`),
  what P-256 and P-384 run on aarch64 and on x86-64 without BMI2 and ADX, in
  the default build of every 64-bit target (`NIST_64`). For reviewers, one
  rule of `check-ct.py` is wider: **"spilled
  counters"** reads a one-operand `mul` or `imul` from the frame as a read,
  not a store into the counter's slot (it writes rdx:rax); any other
  instruction naming the slot, and any real store into it, still overwrites
  it. `test-check-ct.py` tests it both ways (docs/CONSTANT_TIME.md, "The
  NIST curves' whole multiplications, probed"). And one is stricter: **`STACK_CLEAN`** on
  x86-64 reads arithmetic into the frame (`orq %r11, -88(%rsp)`, `negq
  -8(%rsp)`) as a store, never a clear, and an index without a scale
  (`-88(%rsp,%r10)`) as an index; before, it saw neither. Tested both
  ways, and each change break-checked by mutation.

### Changed

- **ML-DSA verification about 1.3 to 1.7 times as fast on x86-64.** Split
  first: on AVX2 a third of ML-DSA-44 verification was expanding `A`, and
  half of that was the scalar rejection step behind the four-way Keccak.
  That step now takes eight candidates at a time with AVX2
  (`avx2::rej_uniform`, intrinsics, as ML-KEM's is: it sees only the
  public `rho`), for key generation and signing as well. Verification also
  subtracts `c * t1` before the inverse transform rather than after, one
  inverse a row instead of two; takes `HighBits` from signing's AVX2 kernel
  and runs `UseHint` only where a hint is set, at most `omega` coefficients,
  rather than over every one; and no longer reduces `z`, which BitUnpack
  leaves in range. Signatures and verdicts are unchanged: the sampler is
  held to the scalar step over random and edge-of-`q` blocks and every
  starting count, and verification's `w1` to the two-transform form, byte
  for byte, held and streamed, over random keys and messages with the
  challenge, hints and `z` changed; and the `z` bound check, now a function
  of its own, directly at `+-(gamma1 - beta)` (refused) and
  `+-(gamma1 - beta - 1)` (accepted) in every parameter set, since a
  signature with `z` at the bound is refused by the challenge anyway and so
  cannot test it; each break-checked. Median verify, in
  microseconds, alternating builds, ten rounds, heavy load (71 to 80
  compiler and solver processes): AVX2 (`--cfg ic_no_avx512`) 40.7 to 26.6
  (ML-DSA-44), 74.3 to 55.3 (-65), 113.1 to 72.2 (-87); AVX-512 37.9 to
  22.4, 57.0 to 39.9, 77.2 to 45.4. Key generation, whose pairwise test
  verifies, 1.1 to 1.6 times as fast; signing at parity. What is left is
  mostly Keccak: the four-way permutation for `A`, and `H(pk)`.

- **AES key expansion runs on AES-NI.** On x86 and x86-64 with AES-NI,
  AES-128, -192 and -256 keys are expanded with `AESKEYGENASSIST`, and the
  equivalent inverse cipher's keys derived with `AESIMC`, in one
  straight-line assembly block per key length (`aes/x86_keyexp.rs`) that
  writes the round keys where they lie, in place of the portable recurrence
  with an `AESENCLAST` S-box and the copy out of it. Every other target
  keeps the portable schedule. Round keys are byte-identical: the new
  expansion is held to FIPS 197 Appendix A, every word of all three
  examples (now in the tree, for the portable schedule too), and to the
  portable schedule over 10,000 random keys of each length, both schedules;
  a round constant changed at any key length fails both. A dead-stack test
  checks that keying in place, and AES-GCM's `new_in`, leave no round key
  below them. Three new compiled-code probes, `ct_aes128_aesni_expand`,
  `ct_aes192_aesni_expand` and `ct_aes256_aesni_expand`, also required to
  zero the vector registers they use. Key setup (`Aes256::new`), under
  load, alternating builds: about 138 to 62 ns at every key length;
  `Aes256Gcm::new` 225 to 130 ns; AES-256-GCM sealing with a key set up
  per message 169 to 264 MiB/s at 64 bytes and 1930 to 2669 MiB/s at
  1 KiB.

- **SHA-384 and SHA-512 on x86-64 use BMI2 where the CPU has it.** The
  AVX2 kernel's source is also compiled with BMI1 and BMI2 (`rorx`, `andn`)
  and chosen at run time where all three are present, and the one-shot
  `digest` no longer builds a whole hasher (whose unused block buffer it
  zeroed and wiped) around its schedule. Every wipe is kept. SHA-512 about
  1.08 times as fast from 16 KiB to 4 MiB, 1.12 at 1 KiB and 1.22 at 32
  bytes; HMAC-SHA512 1.08 at 4 MiB (ic-bench vg-hash, alternating builds,
  under load). A new compiled-code probe, `ct_sha512_avx2_bmi2_compress`;
  the AVX2 kernel's own code is unchanged.

- **SHA-384 and SHA-512 compress two blocks at a time on x86-64** where the
  CPU has AVX2, BMI1 and BMI2, over every run of two blocks or more: both
  blocks' message schedules in `ymm` registers, two words of each block to
  a register, with `W + K` stored for the scalar rounds of both, OpenSSL's
  arrangement. The `W + K` area is wiped when the call returns. An odd
  block over goes to the one-block kernel. Digests are unchanged; a new
  test holds SHA-384, SHA-512, SHA-512/224 and SHA-512/256 to the portable
  path at every length to 2048 bytes and random lengths to 64 KiB, one-shot
  and fed in random pieces. SHA-512 about 1.3 times as fast from 1 KiB to
  4 MiB (632 to 823 MiB/s at 4 MiB), SHA-384 about 1.2, HMAC-SHA512 1.27
  at 4 MiB; against verified-garbage, parity from 1 KiB up where it was
  about 0.78 (ic-bench vg-hash, eight alternating runs of each build,
  medians of the per-run ratio to verified-garbage, under load). A new compiled-code probe,
  `ct_sha512_avx2_bmi2_compress2`; the one-block kernels are unchanged.

- **SHA-256's one-shot `digest` builds its padded tail in registers** on
  SHA-NI, rather than padding into a buffer and reading it back: no buffer
  to fill and wipe, and no wait on the padding stores before the last
  block's loads. SHA-224 and SHA-256 `digest` at 32 bytes about 1.8 times
  as fast, at 64 bytes about 1.4 times, parity from 1 KiB (ic-bench vg-hash,
  alternating builds, under load). Digests are unchanged; a new test holds
  the path to the portable one at every length to 1024 bytes.

- **RSA private operations are faster on AVX-512 IFMA**: RSA-2048 signing
  and decryption about 1.5x and 1.8x, RSA-3072 1.3x to 1.6x, RSA-4096
  about 1.5x (medians of six alternating rounds against the previous tree
  on a Ryzen 9 9900X under load from other builds, two runs; docs/CONSTANT_TIME.md, "The
  dual IFMA exponentiation"). Two changes. The 1536- and 2048-bit kernels
  hold `a` and the modulus in `zmm16` and up for the whole product, where
  they were memory operands of every multiply-add: on Zen 5 those issue at
  one a cycle against two from registers, and that, not the kernel's
  latency chain, was the limit. And the two CRT halves of an RSA-2048
  private operation now run in one loop (`ifma::pow2_fixed`), each product
  of one interleaved row by row with the same product of the other, two
  independent chains where there was one; with the operands still in
  memory that interleaving measured no faster, so it needed the first
  change. Results are byte-identical: every existing vector and CAST, and
  new tests comparing both halves together with each alone, and the
  private operation with the portable path, on random keys of 2048, 3072
  and 4096 bits, including blocks that are multiples of a prime. The
  exponentiations end by clearing `zmm16`-`zmm27` as well, which held a
  prime. The kernels and that clear write `zmm16` and up undeclared where
  the build does not enable AVX-512F, so each is `#[inline(never)]` and
  listed in `ic-core/tests/avx512_clobbers.rs`. A new compiled-code probe, `ct_rsa_ifma_pow2_1024`; the code
  behind `ct_rsa_ifma_pow_1024`, `_1536`, `_2048` and `ct_rsa_ifma_amm_2048`
  changed, and each passes at its old ceiling. Other CPUs and paths are
  unchanged.

- **RSA-3072 and RSA-4096 private operations are faster again on AVX-512
  IFMA**, about 1.1 to 1.15 times as fast (per-round medians 1.09 to 1.17
  under load): their two CRT halves now run in one loop too, as
  RSA-2048's do, on new dual kernels at 1536 and 2048 bits (`amm4x2`,
  `amm5x2`; docs/CONSTANT_TIME.md, "The dual IFMA exponentiation at 1536
  and 2048 bits"). Two sets of accumulators a half, as the single kernels
  keep, do not fit the 32 vector registers beside both halves' operands;
  one set a half does, with a longer chain a row in each half and the two
  chains side by side, about 1.15 times as fast a pair of rows as two
  single kernels. Keeping two sets and reading one half's operands from
  memory measured 1.0 to 1.07. Results are byte-identical: the existing
  tests now run the pair at these widths against each half alone and
  against the portable path on random 3072- and 4096-bit keys, including
  blocks that are multiples of a prime, and the blinded-exponent and
  vector-residue tests run on them too. The exponentiation ends by clearing
  `zmm16`-`zmm31` and `k1` (`clear_vregs_dual`); the kernels and that
  clear are `#[inline(never)]` and listed in
  `ic-core/tests/avx512_clobbers.rs`. New compiled-code probes,
  `ct_rsa_ifma_pow2_1536` and `ct_rsa_ifma_pow2_2048`, with `exp_bits`
  named public on the stack; the code behind `ct_rsa_ifma_pow_1536` and
  `_2048` changed only in calling the context's drop rather than inlining
  it, and both pass at their old counts.

- **ChaCha20-Poly1305 without AVX-512: one pass, 1.2 to 1.4 times
  faster from 512 bytes up.** On the AVX2 backend, Poly1305 in radix 2^64
  is now written between the eight-block ChaCha20 kernel's quarter rounds
  (`chacha::avx2::eight_blocks_mac`), one block every two or three, so the
  scalar multiplies run while the vector units do the rounds. Before, the
  AEAD cost the keystream and the MAC added, where verified-garbage's AVX2
  AEAD, read in its assembly, does exactly this. Sealing MACs each group
  while the next group's keystream is made, and the last group while a
  tail over one block has its keystream made as one more group, into the
  wiped scratch; opening MACs each group in the call that decrypts it, its
  reads before the XOR, checks the tag before the tail is decrypted, and
  wipes the whole buffer on a mismatch, as before. Measured under
  `--cfg ic_no_avx512`, base and change alternated eight times, median of
  per-run medians [range] MiB/s, the machine at 90-99% CPU: seal 1 KiB
  1384 [1285..1563] to 1716 [1627..1811], 16 KiB 1989 [1727..2092] to
  2716 [2594..2824], 1 MiB 2147 [1837..2231] to 2853 [2702..2943]; open
  (with a copy in) 1079 to 1542, 1563 to 1919 (ranges overlap), 1551 to
  2202; seal 1000 bytes 889 to 1642. Against verified-garbage's AVX2 seal,
  1.40 to 1.48 times slower before; now 1.1 to 1.3, at parity in some
  runs, the rest about the keystream's own gap. The AVX-512 backend does
  not take this path: parity. New probe `ct_chacha20_avx2_eight_blocks_mac`;
  no existing probe's code changed. New tests
  `the_stitched_aead_matches_the_two_pass_one` and
  `the_stitched_path_wipes_its_scratch`. The one-time Poly1305 key is made
  in wiped scratch rather than returned by value, which left a copy in the
  frame, and the 4 KiB of stack below the path is scrubbed on return
  (`ic_core::stack_scrub`): the compiler spilled words of `r` and `s` to
  slots no wipe reached. Test
  `the_stitched_path_leaves_no_poly1305_key_in_dead_stack`. A message too long for the 32-bit counter goes
  to the two-pass path, which checks the tag before refusing it.

- **`ic_hpke::pq::KeyPair` keeps its seed expanded.** Decapsulation no
  longer repeats ML-KEM's key generation and the other half's public key
  on every call: the pair holds the ML-KEM decapsulation key and the P-384
  or X25519 secret, in `Zeroizing` buffers wiped on drop, and is about 3 KiB
  larger. `setup_receiver` (and so `open_in_place` and `open`) measured
  about 20% faster for MLKEM1024-P384 and 35% for X-Wing with `std`, about
  45% for both without it; making a pair is unchanged. The constructors
  build the pair in a wiped slot, so that its expanded keys are not left
  in their frames, and `ic-hpke/tests/no_std_residue.rs` checks that for
  `from_private` and `generate` (break-checked by building in a local).
  The public API is unchanged.

- **P-384's scalar ring inverts by divsteps**, on 64-bit targets, as its
  field and P-256's and P-521's scalar rings already did: ECDSA signing's
  nonce inverse `k^-1`, which was Fermat's `k^(n-2)` in the generic ring.
  The same constant-time `safegcd::invert_384` as the field's, eighteen
  fixed batches, with the order as the modulus; verification already ran it
  on `s` through `EcdsaCurve::invert_public_scalar`, which goes, since the
  ring's own inversion is now the same thing. Signatures are byte-identical
  (RFC 6979 vectors, Wycheproof, and a test recomputing `s` by Fermat over
  200 keys and messages). A new compiled-code probe, `ct_p384_fn_invert`,
  on every 64-bit target. 32-bit targets keep Fermat. P-384 signing, under
  load, alternating builds: 45.9 to 28.1 us with AVX-512 (parity with
  verified-garbage, from 1.6-1.9x slower), 53.8 to 36.2 us without.

- **ChaCha20 without AVX-512: about 1.2 times faster, ChaCha20-Poly1305
  sealing about 1.15 times, from 1 KiB up.** The eight-block AVX2 kernel
  (`chacha::avx2::eight_blocks`) took its keystream back to block order
  by gathering it from its scratch array a word at a time, which the
  compiler made 512 one-byte read-modify-writes per 512-byte group: about
  as many instructions as the twenty rounds. It now reads the rows back
  four at a time and transposes them in registers (`vpunpck*`,
  `vperm2i128`), XORing 32 bytes at a time. Fixed shuffles at fixed
  addresses; the keystream still passes only through the wiped scratch.
  Split first under `--cfg ic_no_avx512`: the keystream alone was 1.4 to
  1.5 times slower than verified-garbage's AVX2 path, Poly1305 alone at
  parity, the AEAD about the sum of the two. Best of 25 batches, base and
  change alternated eight times on a loaded machine: keystream 2654 to
  3255 MiB/s at 16 KiB, 2687 to 3283 at 1 MiB; seal 1856 to 2142 and 1943
  to 2244; ranges apart; 64 B unchanged. The AVX-512 path does not use
  this kernel for its bulk. New test
  `the_avx2_keystream_matches_the_portable_one_at_random_lengths`. The
  remaining gap to verified-garbage's AVX2 AEAD, which runs faster than
  its two halves added and so appears to interleave them in one pass, is
  not closed here.

- **The RSA private operation blinds its CRT exponents on every call.**
  Signing and decryption with a key that has its primes raise to
  `dP + kP (p - 1)` and `dQ + kQ (q - 1)` rather than to `dP` and `dQ`, with
  64-bit `kP` and `kQ` new for each call, so the exponent the exponentiation
  sees changes from call to call. Results are unchanged (Fermat), and every
  existing vector and CAST passes as it did. The factors are HMAC-SHA-256,
  under a key derived from `d` when the key is built, of a per-key salt, 16
  bytes of the caller's randomness where the operation has a random source
  (PSS signing with a key that has its primes, which draws them after the
  salt, and key generation's pairwise test), a per-key call counter and the
  input block: secret, and unpredictable without the private key, with
  no random source added to the API. The salt is drawn each time a key is
  built -- with `std` from the operating system (`ic-rsa` now depends on
  `ic-drbg` under `std`), without it by `generate` from its random source --
  so a key loaded again does not repeat its factors. Without `std`, a key
  built by `from_primes` has no salt, and repeats its factors from one
  build to the next for PKCS#1 v1.5 signing and OAEP decryption; the
  module docs say how to avoid that.
  The blinded exponents are a fixed 64 bits longer than the primes, and the
  exponentiation's sequence of operations depends only on that length. The
  factors, the blinded exponents and the HMAC state are wiped; the residue
  and stack-scrub tests look for them. Covers the portable, MULX/ADX and
  IFMA paths, every key size to 8192 bits, and the pairwise consistency
  test of key generation. Keys built from `n`, `e` and `d` alone are not
  blinded. `ic-rsa` now depends on `ic-mac`. Expected cost about 3 to 6
  percent of a signature (64 more exponent bits per half); measured on a
  loaded machine, RSA-2048, -3072 and -4096 signing were within noise of
  parity to about 8 percent slower on the IFMA and on the MULX/ADX path.

- **Three branches on public values gone from the NIST curves' windowed
  multiplications.** `gentable::signed_digits_w`, every windowed
  recoding's, reads the next scalar word
  always, shifted so that the mask clears it where the window does not
  reach it (`shrdq`, where it was `cmpq $59; jbe`); `gentable::multiples`,
  which builds each window of a point and the generator tables, runs in pairs, a doubling and an addition, where it branched
  on the counter's parity; and `p384_x86::mul_scalar` takes the scalar out
  of Montgomery form by the ring's MULX/ADX product with one, where
  `to_bytes` ran the generic word loop. The same operations, in the same
  order; outputs are unchanged (the existing vectors and cross-checks).
  None of the three depended on a secret. ECDH on P-256 and P-384 is at
  parity, on the MULX/ADX and the IFMA path.

- **The CNSA 2.0 profile gains a member, `hpke-mlkem1024-p384`**, for
  encryption to a public key, as `ic_hpke::pq::Suite::CNSA` only (HKDF-SHA384
  and AES-256-GCM), and `Profile::choose(Intent::EncryptToPublicKey)` answers
  it. It is on the same footing as `mlkem1024-p384`, whose KEM it is, and
  carries the same serious constraint: the combiner is a bare SHA3-256, which
  the advisory's Table I allows only inside hardware, so prefer
  SecP384r1MLKEM1024 where a TLS connection would serve, and ask an assessor
  before a national security system relies on it. HPKE with ML-KEM-1024
  alone, HPKE with X-Wing and the DHKEM suites stay outside it. A member of
  this library's CNSA 2.0 profile, not an approval of any kind. `ic profile
  cnsa-2.0` lists the new choice.
- **The AVX2/AVX-512 ChaCha20 paths now clear the dead stack below them on
  return in `std` builds.** The eight-block AVX2 kernel left its starting
  rows (eight copies of each key word), three rows of keystream and round
  state in its own frame, and under `-C target-cpu=x86-64-v3` with fat LTO
  LLVM promoted `&[u8; 32]` key parameters to by-value copies in the
  caller frames. The eight-block loop is now `avx2_groups_unscrubbed`
  (out of line, keeping `k` as a pointer through `black_box`) wrapped by
  `avx2_groups`, which overwrites 2 KiB below itself once the loop is done
  (`EIGHT_SCRUB`), so `chacha20_xor`, the two-pass ChaCha20-Poly1305 and
  the OpenSSH packet cipher leave none of it across default, `x86-64-v3`
  and `x86-64-v4` builds. Only where that kernel ran: messages under 512
  bytes, the AVX-512 backend and the portable one are unchanged. The pair
  kernels and the AVX-512 groups leave nothing secret, and the stitched
  AEAD path already scrubbed. Outputs are unchanged; no probe's code
  changed. New test `the_avx2_keystream_leaves_no_key_in_dead_stack`, also
  in `scripts/check.sh` (docs/CONSTANT_TIME.md, "The AVX2 ChaCha20
  keystream").
- **The prepared ML-KEM keys scrub the stack they used**, in `std` builds,
  as the one-shot functions do: `PreparedDecapsulationKey::decapsulate` and
  `PreparedEncapsulationKey::encapsulate` and `encapsulate_deterministic`
  overwrite 16 KiB below themselves on return, and
  `PreparedDecapsulationKey::new` 32 KiB. Without it, decapsulation left
  0.8 to 1.4 thousand bytes that depend on `s` in dead stack, to 9.3 KiB
  below the caller; encapsulation as many that depend on `m`, to 7.6 KiB,
  though the key is public; and construction copies of `s`, to 14.5 KiB
  (ML-KEM-1024). With it, none below the caller's frame, on the AVX2 and
  the portable path, for all three parameter sets. A new test,
  `ic-mlkem/tests/stack_scrub.rs`, fails if a scrub stops running, and
  another that dropping a prepared decapsulation key clears `s` and `z`
  (it did already). Outputs are unchanged (ACVP vectors). The scrub costs
  about 3 percent of a prepared operation of 2.6 to 7.6 microseconds,
  1.8 to 6.7 percent across runs, and 0.1 to 0.4 microseconds once per
  constructed key (docs/CONSTANT_TIME.md, "Stack scrubbing after the
  prepared ML-KEM keys").
- **RSA key generation and finite-field Diffie-Hellman scrub the stack they
  used**, in `std` builds: `ic_rsa::generate` and
  `RsaPrivateKey::from_primes` overwrite 64 KiB below themselves on return,
  and so do FFDH `public_key`, `agree` and `generate_key_pair` on every
  group. Measured with two secrets on a painted stack on the IFMA, MULX/ADX
  and portable x86-64 builds, they left 300 to 33 000 secret-dependent
  bytes: key generation as deep as 35 KiB (48 KiB above 4096 bits),
  `from_primes` 38 KiB, FFDH 55 KiB; with the scrubs, none below the
  caller's frame, which holds the returned key. Key generation also wipes,
  in every build, the buffer each candidate prime was drawn into (it was
  not wiped, and held both primes), the candidates, `p - 1` and `q - 1`,
  the Miller-Rabin test's prepared modulus and squarings, and the CRT
  parameters' intermediates on the error paths. The private operation on
  the portable backend, not measured before, reaches 28 KiB (47 KiB at
  8192 bits), inside its existing 32 and 64 KiB scrubs. New test
  `ic-rsa/tests/stack_scrub.rs`. Keys, shared secrets and test vectors are
  unchanged, and key generation and FFDH measured at parity (docs/CONSTANT_TIME.md, "Stack scrubbing after RSA key
  generation and finite-field Diffie-Hellman").
- **The NIST selects no longer leave the selected entry or the digit's
  sign on the stack.** On x86-64, P-384's affine window read spilled two
  words of `y` and the sign below the stack pointer, Brainpool P-512r1's
  ten words, P-256's copied `y` to the stack for its assembly `sub`, and
  P-384's Jacobian read and P-256's AVX2 scan returned the entry through a
  copy in their own frames; builds without `std` scrubbed none of it. The
  selects now write into the caller's entry (`select_into`), the scans
  store straight into it (the AVX2 kernel unchanged, given it as its
  out-parameter), and the negation is `Field::negate_masked`: `p - y`
  selected limb by limb, each limb read once. Read in the compiled code on
  x86-64 and AArch64 for every curve on the generic code; nothing is stored
  but the wiped masks. `check-ct.py` gains `STACK_CLEAN`, a rule that a
  probe's frame holds only zeros where it stored when it returns, and four
  probes it holds on both 64-bit targets (`ct_p384_comb_select`, now off
  x86-64 too, `ct_p256_table_select`, `ct_p256_window_select`,
  `ct_p384_window_select`); the old code fails it. ECDSA and ECDH on
  P-256, P-384 and P-521 measured at parity (docs/CONSTANT_TIME.md, "The
  selects' entry and sign, into the caller's memory").
- **The NIST scalar multiplications wipe the scalar and the selected
  entry.** Without `std`, where nothing scrubs the stack, ECDH and ECDSA on
  P-256 and P-384 left the whole secret scalar -- the private key, or
  signing's nonce, from which one signature gives the key -- in dead stack,
  as bytes and as signed digits, 3 to 18 KiB below the caller, on the
  portable and the AVX-512 IFMA multiplications. The portable, prepared-key and IFMA
  multiplications now hold the scalar's bytes and digits and the selected
  entry in wiped slots, as the MULX/ADX ones did; `AffineWindow::add_to`
  reads its entry into the caller's slot; `scalar_from_slice` wipes its
  copy of the key, and `from_bytes` the limbs it decodes the key into, on
  every curve. A paint-and-diff harness finds no run of the key or
  its digits afterwards; residue checks: see the tests. `check-ct.py`'s `STACK_CLEAN`
  now also holds the vector scans the masks go to by address
  (`ct_p256_scan_avx2` and two new probes, `ct_p256_ifma_scan` and
  `ct_p384_ifma_scan`). ECDSA and ECDH on P-256 and P-384 measured at
  parity on the IFMA, MULX/ADX and portable builds (docs/CONSTANT_TIME.md,
  "The scalar and the entry in the multiplications' frames").
- **Ed448 key derivation and signing, FFDH and RFC 6979 leave fewer named
  secrets in dead stack without `std`.** Measured with two secrets on a
  painted stack, searching for every eight-byte run of each named secret:
  Ed448's `public_key`, `Ed448Key::from_seed` and `sign` left the seed,
  the private scalar and the nonce r: the scalar and prefix were built in
  locals and copied into the key, and `mul_add` decoded the scalar and r
  into words it returned by value. The key is now derived in place,
  `mul_add` decodes into arrays it wipes, and the nonce hash's SHAKE256
  state is taken out with `mem::take` before `finalize_xof` consumes it:
  none of the three is found afterwards. FFDH `agree` on ffdhe2048
  (whose exponentiation ffdhe3072 and ffdhe4096 share) left the whole
  shared secret 34 KiB down, returned through two copies of which only
  the last was wiped; the exponentiation now writes into the caller's slot (`FixedModulus::pow_into`), and
  `FixedUint::from_be_bytes` builds its result in place. RFC 6979's
  `hmac` helper writes each K and V into a wiped buffer of
  `rfc6979_nonce`'s, where four tags had been left side by side on the
  portable P-384 build. The FFDH key's low words and the last V, left
  then, have since been fixed ("Residue follow-ups"); residue checks: see
  the tests. New tests `ic-ec/tests/no_std_residue.rs` and
  `ic-rsa/tests/no_std_residue.rs`, run without `std` and, by
  `scripts/check.sh`, optimised. Signatures, keys and shared secrets are
  unchanged (docs/CONSTANT_TIME.md, "Ed448, RSA and FFDH residue without
  `std`").
- **HMAC, SHA-2, HKDF and post-quantum HPKE leave fewer secrets in dead
  stack.** SHA-2's and HMAC's finalizations took their states by value, so
  each call left the moved-from state -- for HMAC-SHA-384 the key XOR the
  pads, the inner digest and the tag -- in a frame nothing wiped. SHA-2 now
  finishes in place into the caller's output; the internal `Digest` and
  `Mac` traits gain `finalize_in_place` and `Mac` gains `rekey` (not API;
  the public traits and `finalize` are unchanged, and SHA-2, SHA-3 and HMAC
  implement them); HMAC finishes both states in place, wipes its inner
  digest and XORs the key out of line; HKDF keys once per expansion, clones
  per block and wipes each block. Without `std`, HMAC-SHA-384's `mac` left
  1579 key-dependent bytes and now 111, and HKDF-SHA-256 no block of its
  output. In `ic_hpke::pq`, MLKEM1024-P384's seed expansion and combiner
  write into the caller's memory and the AEAD nonce into a wiped slot:
  without `std`, setting up a receiver no longer leaves the ML-KEM or P-384
  private key, z or the shared secret. With `std`, the setups,
  `seal_in_place` and `open_in_place` scrub 32 KiB on return, measured:
  after a seal or open no named secret is left. The key schedule's output
  carried by the returned context, `Mac::new`'s by-value keyed state and
  RFC 6979's helper in `ic-ec`, left then, have since been fixed ("Keyed
  in place", "Residue follow-ups").
  New tests `ic-kdf/tests/no_std_residue.rs`, run optimised by
  `scripts/check.sh` too, and `ic-hpke/tests/stack_scrub.rs`. Outputs are
  unchanged. HKDF is faster, since expand keys once per call rather than
  once per block (HKDF-SHA-384, 112 bytes: 3.35 to 2.30 us); the rest
  measured at parity (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE
  residue").
- **Keyed in place: HMAC, AES-GCM, ChaCha20-Poly1305 and the HPKE context
  no longer leave a moved-from copy of their keys.** `Mac::new` and
  `Aead::new` return the keyed instance by value, and the copy each return
  made stayed in a dead frame: for HMAC-SHA-384 the key XOR the pads, for
  AES-256-GCM the round keys and the hash key's powers. New provided
  methods key in the caller's memory instead: `Mac::new_in(&mut
  Option<Self>, key)` with `Mac::finalize_in_place(&mut self)`, and
  `Aead::new_in(&mut Option<Self>, key)`, which AES-GCM (round keys, and
  on x86-64 the GHASH table, computed where the slot lies) and
  ChaCha20-Poly1305 implement; any other implementation stores `new`'s
  result. `ic_core::WipedSlot<T>` is an `Option` whose bytes are wiped on
  drop, after the return value is written; `ic_hash::hmac_sha256_finish_into`
  writes the SHA-NI HMAC tag into the caller's buffer. Existing signatures
  are unchanged. HKDF, PBKDF2, KBKDF and HPKE's key schedule key HMAC in
  place; HKDF writes each block straight into its wiped buffer; HPKE's
  context is built in a slot, its AEAD keyed there, and the post-quantum
  setups move it out of a `WipedSlot` and scrub (with `std`) once the
  return value is written. Measured (x86-64): without `std`, HKDF-SHA-384
  leaves 130 key-dependent bytes where it left 2628, and neither hash
  leaves its PRK or pads; with `std`, HKDF-SHA-256 no longer leaves its
  last output block (it left 18 windows); `pq::setup_sender` and
  `setup_receiver`, their context dropped in place, leave no key, nonce or
  exporter secret in either build, and AES-256-GCM through `new_in` none of
  its key or H. The GHASH table's drop wipes each table in its own loop.
  New tests `ic-hpke/tests/no_std_residue.rs`, and `ic-kdf`'s now run with
  `std` too; both run optimised in `scripts/check.sh`. `new` returns by
  value; use `new_in` to key in place. Outputs are unchanged.
  With `std`, `Aes256Gcm::new` is faster (0.42 to 0.34 us) and so are the
  `Suite::CNSA` one-shots (seal 126 to 105 us, open 140 to 114); the rest
  measured at parity (docs/CONSTANT_TIME.md, "Keyed in place").
- **AES-GCM no longer leaves part of its nonce in a dead frame.** For HPKE
  the first message's nonce is the base nonce, a secret. The AES-NI path
  kept `J0` in a callee-saved vector register across its calls, and the
  portable path, without `std`, kept eight bytes of the counter block in a
  callee-saved general register across each block encryption; each callee
  saved the register in a frame nothing wiped. Both now reload the block
  where it is used (AES-NI with a volatile read, the portable path through
  `core::hint::black_box`), and the AES-NI counter block is wiped on drop. `pq::seal_in_place` and `open_in_place`
  leave no run of the base nonce in either build. New tests:
  `ic-kdf/tests/gcm_nonce_residue.rs` (`Aes256Gcm`, with and without
  `std`), `ic-cipher`'s `no_path_leaves_the_nonce_in_dead_stack` (each
  AES-NI kernel), and the base nonce searched for in
  `ic-hpke/tests/no_std_residue.rs`; `scripts/check.sh` runs them
  optimised. Outputs are unchanged; AES-256-GCM over 1 and 16 KiB measured at parity
  with and without `std`, inside a noisy shared machine's spread
  (docs/CONSTANT_TIME.md, "Keyed in place").
- **ECDSA signing without `std` no longer leaves its nonce or RFC 6979's
  state in dead stack.** The RFC 6979 helper keys one HMAC in place with
  `Mac::new_in`, rekeys it for each new `K` and finishes each step into its
  destination, where it keyed with `Mac::new` and finished by value; it
  left the last `V`. Decoding a scalar (`Field::from_bytes`, which the
  nonce goes through) is now an out-of-line call whose stack is scrubbed,
  1 KiB, when it returns: the conversion into Montgomery form kept the
  limbs in its own frame, and on P-384's portable multiplication that was
  the whole nonce. P-521's multiplication holds the scalar's encoding and
  its signed digits in a `Secret`; it left the nonce. Measured (x86-64,
  without `std`): P-256, P-384, P-521 and brainpoolP384r1 signing leave
  no run of the private key, any `K` or `V`, or `k`, on the IFMA and
  portable paths. New tests `ic-ec/tests/ecdsa_residue.rs`, against an
  independent transcription of RFC 6979 checked by `r`, and
  `decoding_a_scalar_leaves_no_limbs_in_dead_stack`; `scripts/check.sh`
  runs both optimised, with and without `std`. Outputs are unchanged;
  signing and verification measured at parity (docs/CONSTANT_TIME.md,
  "Residue follow-ups").
- **FFDH without `std` no longer leaves the private exponent's low words
  in dead stack.** Decoding it moved the value out of an `Option` through
  a vector register the Windows x64 convention has a callee save, and the
  exponentiation's callees saved that register, two words of the key, in
  frames nothing wiped. The exponent is now decoded in place. Measured
  (x86-64, 2048-bit group): `public_key`, `agree` and key generation leave
  no run of the private key. `ic-rsa/tests/no_std_residue.rs` searches for
  the private key too. Outputs are unchanged; FFDH measured at parity
  (docs/CONSTANT_TIME.md, "Residue follow-ups").
- **SHA-2's one-shot `digest` no longer leaves the end of the message in
  dead stack.** Where it has no SHA-NI (SHA-224, SHA-256) or x86-64
  one-shot (SHA-384, SHA-512) path, so on every target without `std`,
  `digest` finished its hasher by value, and the state it was moved from,
  the message's last partial block in its buffer, was left where nothing
  dropped it. It now finishes in place. New test
  `ic-hash/tests/no_std_residue.rs`, run optimised by `scripts/check.sh`
  with and without `std`. Outputs are unchanged (docs/CONSTANT_TIME.md,
  "Residue follow-ups").
- **RSA keys are built in place: without `std`, `from_primes`, `generate`
  and the private operation no longer leave the primes or the private
  exponents in dead stack.** The key was built in locals and moved, 4.5
  KiB at a time, through four frames, and the values it is derived from
  were returned by value: `from_primes` left up to ten copies of each
  prime and four of each CRT value. Now the key is filled in a wiped slot
  where it is returned, the primes are decoded and prepared in the key's
  own moduli, and `dP`, `dQ` and `qInv` are derived into their places;
  Miller-Rabin's values are wiped values written where they lie, and trial
  division's remainders stay in registers. The portable Montgomery
  products spill the modulus's words to their frames, and at a prime
  modulus those are a prime's: the scratch they share now overwrites 1 KiB
  below the frame that drops it, in every build. With `std`, `generate`
  scrubbed before moving the key out and left a whole copy of it; the scrub
  now runs after; and the IFMA exponentiation, which returned its result
  by value, writes into the caller's, so the primality test leaves no
  copy of its last power. Measured (x86-64, 2048-bit, without `std`): no
  run of `p`, `q`, `d`, `dP`, `dQ` or `qInv` after `from_primes`,
  `generate` or `raw_private`. `ic-rsa/tests/no_std_residue.rs` searches
  for all six, and `p - 1` and `q - 1`, after those, `exponent_bytes` and
  the primality test, optimised, with and without `std`. Keys are unchanged:
  a seeded generator gives the same key. Key generation is 2 to 9 percent
  faster, since trial division now starts at the candidate's top word; the
  private operation and `from_primes` measured at parity
  (docs/CONSTANT_TIME.md, "RSA keys built in place").
- The compiled-code probe build is pinned to rustc 1.100.0, in
  `scripts/ct-audit/rust-toolchain.toml`; the workspace still builds with
  stable. `check-ct.py` now runs its compilers in `scripts/ct-audit`, where
  rustup reads the pin, prints the compiler first, and refuses any other
  version, so the assembly it reads, and IronProof records, can be rebuilt
  with the compiler it came from. Install it with `rustup toolchain install`
  in that directory (docs/CONSTANT_TIME.md, "The pinned compiler").
- **AES key setup on the ARMv8 backend runs under `PSTATE.DIT`**, as its
  encryption and decryption already did: `expand` loaded the round keys and
  put them through `AESIMC` without the guard. A new source-reading test,
  `ironcrypto/tests/dit_coverage.rs`, fails when a production call into an
  aarch64 AES, `PMULL` or SHA-2 kernel has no `ic_core::dit::Guard` earlier
  in its function, when a listed kernel no longer exists, or when an aarch64
  kernel file is not classified; the probe wrappers are allowlisted, each
  with its reason (docs/CONSTANT_TIME.md, "Which calls hold the guard").

### Fixed

- **Vector-residue reports name the register.** The test helper
  `ic_core::vregs::stray_words` returned `(register, word, value)` tuples,
  which the tests print with `{:x?}`, register number in hex: `zmm22`
  read as `16`. It returns `vregs::Stray`, printed `zmm22[3] = 0x...`.

- **The NIST curves' recoding no longer leaves the secret scalar in its
  dead frame.** `gentable::signed_digits_w`, which every windowed
  multiplication in `nist` calls first -- P-256 and P-384 on every path,
  and the other curves on the generic group law -- for ECDH, ECDSA
  signing's nonce and the OPRF, is compiled out of line, and
  built the scalar's words and its signed digits in its own frame, copied
  the digits out with `memcpy` and returned without clearing either: the
  private key or the nonce stayed in dead stack below the caller until
  overwritten. With `std`, ECDH's and ECDSA's stack scrub cleared it; nothing
  did without `std`, or for other callers. It is now `signed_digits_into`,
  which writes the digits into the caller's guarded slot and wipes the words
  as it returns (ten `movq $0` on x86-64, `str xzr` on aarch64, read in
  the compiled code). Found by the new whole-multiplication probes; outputs
  unchanged.
  Two more public-value branches are gone in the same way as before: the
  IFMA multiplications' wipe of their accumulator pair (a `flatten`
  iterator's pointer tests) and the generic multiplication's digit loop on
  aarch64 (a test of `i + 1`), each with the same operations in the same
  order. ECDH and ECDSA signing on P-256 and P-384 measured at parity on
  IFMA and MULX/ADX (docs/CONSTANT_TIME.md, "The NIST curves' whole
  multiplications, probed").
- **AVX-512 registers written undeclared can no longer be inlined into a
  caller compiled with AVX-512.** A correctness fix, not a secrecy one:
  where the build does not enable AVX-512F, the workspace's minimum Rust
  cannot declare `zmm16`..`zmm31` or the mask registers clobbered, so the
  vector-register clear (`ic_core::vregs::clear`, run by `Wipe`'s drop), the
  eight- and four-state Keccak kernels (`ic-hash`'s `sha3/zmm.rs`) and the
  register probe behind the tests (`vregs::residue_after`) wrote them
  undeclared. That holds only in a function compiled without AVX-512F. `clear`
  is `#[inline(always)]` and `Wipe::drop` `#[inline]`, both public, and LLVM
  inlines a callee into a caller whose target features are a superset, so a
  downstream `#[target_feature(enable = "avx512f")]` function (Rust 1.89 and
  later), or any caller under LTO, could get the undeclared writes inlined
  over registers its allocator was using: undefined behaviour that could
  miscompile it. Each undeclared block is now in a function that is
  `#[inline(never)]` (`vregs::clear_avx512_undeclared`, `residue_after`,
  `permute_x8`, `permute_x4`; ML-KEM's AVX-512 rejection sampler already
  was), and every caller treats a call as destroying those registers, which
  both x86-64 calling conventions make caller-saved. The xmm0-15 clear stays
  inline, as the Windows argument needs, and a build with AVX-512F declares
  the registers and inlines the whole clear as before. A new source-reading
  test, `ic-core/tests/avx512_clobbers.rs`, fails if a function whose
  `asm!` writes an AVX-512 register undeclared is not `#[inline(never)]`, is
  generic, or is not on its list. `check-ct.py`'s `X86_WIPED_ALL` rule now
  follows a direct call into a body in the same file, path by path, so it
  still proves `ct_vregs_wipe` zeroes every register on every path; the
  "cpu-feature dispatch" rule accepts the stack-alignment push and pop and a
  call into a body that itself takes no input. Found by IronProof's review of
  the probe IR. No measurable cost: Keccak's eight- and four-way
  permutations, ML-KEM-768 key generation and the clear itself measured at
  parity (docs/CONSTANT_TIME.md, "AVX-512 writes the compiler was not told
  about").
- **`Ed25519Key::from_seed` and `Ed448Key::from_seed`: no copy of the key is
  left in dead stack.** Each now builds the key in an `#[inline(never)]`
  inner function that returns it straight into the caller's return place,
  and scrubs from a guard that drops once it is there, as ML-KEM's prepared
  keys do. A new test in `ic-ec/tests/stack_scrub.rs`,
  `from_seed_leaves_no_copy_of_the_key`, looks for the scalar and the nonce
  prefix anywhere in the painted stack after the caller has dropped the key
  (docs/CONSTANT_TIME.md, "The key `from_seed` returned, left in its own
  frame").
- **Without `std`, too: no copy of the key is left in dead stack by
  `Ed25519Key::from_seed` or `Ed448Key::from_seed`.** Their guard now
  scrubs in every build, 1 KiB without `std`, which is less than the key
  derivation has already used and so adds nothing to the deepest stack the
  call reaches. Ed25519's seed expansion writes the scalar and the prefix
  into the key's own fields rather than returning them, as Ed448's does,
  which `Ed25519::public_key` and `Ed25519::sign` share.
  `ic-ec/tests/no_std_residue.rs` now looks for the scalar and the prefix
  after both, with the caller dropping the key where it was returned
  (docs/CONSTANT_TIME.md, "The key `from_seed` returned, left in its own
  frame").
- **Debug builds scrub deeper, to match their larger frames.** With
  `debug_assertions` on, the stack scrub after Ed25519 and Ed448 is 16 KiB
  rather than 8, after ECDH and ECDSA on curves of 256 bits 32 KiB rather
  than 16, and after ECDSA signing on the wider curves 48 KiB rather than
  32. Release builds are unchanged. `ic-ec/tests/stack_scrub.rs` checks each
  operation to the depth its scrub reaches in the profile it is built in
  (docs/CONSTANT_TIME.md, "Debug builds scrub deeper").
- **SHA-384 and SHA-512 leave no copy of the message's last block in dead
  stack.** The copy of the block taken out of the buffer to compress it is
  wiped, and the one-shot `digest`, where it does not take the x86-64 `std`
  path, finishes its state in place and drops it rather than moving it into
  `finalize`. `ic-ec/tests/no_std_residue.rs` now looks for the seed after
  `Ed25519Key::from_seed` as well (docs/CONSTANT_TIME.md, "SHA-512's copies
  of the message without `std`").
- **`ic-ffi` without default features no longer declares a dependency it
  does not use.** `ic-drbg` is optional and enabled by `std`, the only
  build that draws from the OS; the tests keep it as a dev-dependency.

## 0.7.0

Four post-quantum schemes this library does not implement now have ontology
entries, so that a request for one by name is answered with its status and
the reason rather than "unknown algorithm". None is in the build, none is FIPS
approved, and `recommend` never offers one. FrodoKEM-1344 is implemented, in a
new crate, as a component for a hybrid; it is not FIPS approved, and
`recommend` never offers it on its own. The hybrid is here too:
ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384, which `recommend` offers only
where a policy rules out the smaller hybrids, such as with Module-LWE
excluded. With nothing excluded every answer is unchanged. IronCrypto is not
CMVP validated.

0.7.0, not 0.6.1: `ic_ontology::Recommendation` gains a public field and
`ic_ontology::Relation` a variant, which break code outside the workspace
that builds the one or matches the other exhaustively. Compatibility with
0.6.0 was not machine-checked (cargo-semver-checks was not run, offline), so
breaks beyond those below are not ruled out.

### Breaking

- **`ic_ontology::Recommendation` gains a public field, `strength`**: the
  answer's strength under the policy (see "Hybrids are modelled as hybrids"
  under Added). A struct literal naming every field fails with E0063, and a
  pattern without `..` with E0027. `ic recommend --json` and MCP
  `crypto_recommend` add `classicalBits` and `quantumBits`.
- **`ic_ontology::Relation` gains a variant, `Combines`.** `Relation` is not
  `#[non_exhaustive]`, so an exhaustive `match` fails with E0004; add an arm.
- **`rests_on`, `affected_by` and `restsOn` include `one-way-functions`**
  (see Changed): code comparing those sets for equality has to allow for it.
- **The ontology's standard id `draft-ietf-lamps-pq-composite-sigs-19` is
  now `RFC 10073`** (see Changed): code matching on the old identifier has
  to change.
- **`recommend agree-key` answers the three-way hybrid under policies that
  had no answer, or a classical one** (see Added): post-quantum with
  Module-LWE excluded, and under `--compat` with a 192- or 256-bit classical
  floor and Module-LWE excluded, where it answered X448 or ECDH P-521. With
  nothing excluded every answer is unchanged.

### Added

- **`ic-frodokem`**, a new crate (so there are twenty-six): salted
  FrodoKEM-1344-SHAKE and FrodoKEM-1344-AES from
  draft-longa-cfrg-frodokem-03, cited as draft-longa-cfrg-frodokem-04 (5
  December 2026; implemented from -03, with which -04 agrees on every point
  the implementation depends on: see docs/FIPS.md), key generation,
  encapsulation and decapsulation, `no_std`, with the 1344 x 1344 matrix
  generated a few rows at a time and never held. Each variant reproduces all 100 of the
  designers' known-answer cases (microsoft/PQCrypto-LWEKE at 6f92cb7), every
  byte of key pair, ciphertext and shared secret; the bundled vectors keep
  the seed, the shared secret and SHA-256 of the rest
  (`scripts/gen_frodokem_vectors.py`). Not FIPS approved. Use it only in a
  hybrid that includes a classical (ECDH) share, such as the one below.
  eFrodoKEM, FrodoKEM-640 and FrodoKEM-976 are not implemented. Re-exported
  as `ironcrypto::frodokem`.
- **Ontology entries `frodokem-1344-shake` and `frodokem-1344-aes`**,
  `available`, `not-approved`, resting on `lwe`, with the serious constraint
  `frodokem-only-in-a-hybrid` quoting BSI TR-02102-1 and the draft.
  `recommend` drops them before ranking (`ic_ontology::select::NEVER_STANDALONE`,
  `Query::standalone_only`); post-quantum key agreement with Module-LWE
  excluded answers the hybrid below instead. Both carry a `pairs-with` edge
  to `ml-kem-1024` and to `ecdh-p384`. The `frodokem` entry now covers only the
  planned FrodoKEM-640, FrodoKEM-976 and eFrodoKEM, and the alias
  `frodokem-1344` resolves to the SHAKE variant.
- **Two self-tests**, `frodokem-1344-shake` and `frodokem-1344-aes`, each the
  designers' case 0 through all three operations. `TEST_COUNT` is 145 with the
  hybrid's, below, still
  89 in an approved-only build, which leaves FrodoKEM out.
- **Three constant-time probes**, `ct_frodo_sample`, `ct_frodo_decode` and
  `ct_frodo_verify_select`, in `scripts/check-ct.py`.
- **`Zeroize` for `[u16]` and `[u16; N]`** in `ic-core`.
- **draft-longa-cfrg-frodokem-04** in the standards knowledgebase, as an
  informational Internet-Draft. It was added as -03 and replaced by -04 (5
  December 2026), which changes only the draft's front matter: its algorithms,
  parameters, tables and section numbers are -03's, so no code or vector
  changed (docs/FIPS.md records the comparison). The FrodoKEM entries, the
  hybrid and the crate documentation cite -04.

- **`hqc`** (HQC; aliases include `hqc-128` and `hqc-1`), **`frodokem`**
  (`frodokem-640`, `-976`, `-1344`, `efrodokem`) and **`fn-dsa`** (FN-DSA,
  `falcon`, `falcon-512`, `falcon-1024`), each `planned`. NIST selected HQC as
  a backup for ML-KEM; NIST IR 8547 (October 2026) says FIPSs specifying
  HQC-KEM and a signature algorithm derived from FALCON are under development,
  and no draft of either has been published. FrodoKEM is in ISO/IEC
  18033-2:2006/Amd 2:2026 according to its team; NIST did not select
  it. Each entry carries the constraint `fips-not-yet-published` (HQC, FN-DSA)
  or `frodokem-976-or-1344` (BSI TR-02102-1's sets), and HQC's lists the
  published timing attacks on its implementations.
- **`classic-mceliece`**, `excluded`, with every NIST round-4 parameter set as
  an alias. NIST IR 8545 records that it is no longer under consideration in
  NIST's process, and BSI's note of 2026-09-29 says it "should currently no
  longer be used in new developments or when planning new cryptographic
  applications".
- **Four hardness assumptions**: `ntru`, `lwe` (plain, unstructured LWE),
  `qc-syndrome-decoding` and `goppa-decoding`, accepted by `ic recommend
  --without`, `ic ontology assumptions`, `crypto_assumptions` and
  `ic_fips::disable_assumption`. Each but `lwe` reaches only its one
  unimplemented entry; `lwe` reaches FrodoKEM and the hybrid built on it.
- **Paper 1's NTRU result on `ntru`**, quoting its abstract, from the same
  pinned sources as the module-lattice findings, with
  `reaches_implemented_parameters: false`: nothing implemented here rests on
  NTRU lattices.
- **NIST IR 8413-upd1, NIST IR 8545 and NIST IR 8547** in the standards
  knowledgebase, as informational status reports, cited by these entries.

- **Hybrids are modelled as hybrids.** A new relation, `combines`, names a
  hybrid's components, which are alternatives for security; X-Wing,
  MLKEM1024-P384, the four composite KEMs and the four composite signatures
  use it for their components and keep `built-on` for their combiners' hashes.
  `ic_ontology::survives` says whether an entry still holds with a set of
  assumptions taken as broken (a hybrid only falls when every component does),
  `ic_ontology::stands` whether it may still be used (a hybrid needs at least
  two surviving components, one quantum-safe if it was), and
  `ic_ontology::strength_under` its strength then, which means something only
  for an entry that stands. `Query::excluding`, `recommend` and
  `ic_fips::disable_assumption` apply `stands`. `Recommendation::strength`
  is the answer's strength under the policy and `quantum_safe()` reads it;
  `ic recommend --json` and MCP `crypto_recommend` report it as
  `classicalBits` and `quantumBits`. `rests_on` and
  `affected_by` still report the union, so the lists of affected algorithms do
  not change. For every two-component hybrid `stands` is the old rule, and
  with nothing excluded every `recommend` answer is unchanged, held by a new
  test against answers recorded before the change.
- **`ic_hpke::mlkem1024_frodokem1344_p384`**, a three-way hybrid KEM:
  ML-KEM-1024, FrodoKEM-1344-SHAKE and ECDH on P-384, secure while any one of
  them is. The key is SP 800-227's combiner (14) with the SP 800-56C one-step
  KDF over SHA-512, cut to 32 bytes: `SHA-512(00000001 || Z_ecdh || ss_mlkem
  || ss_frodo || FixedInfo)`, FixedInfo being all three ciphertexts, all three
  encapsulation keys and the label `IronCrypto ML-KEM-1024+FrodoKEM-1344-SHAKE+ECDH-P-384 v1`,
  every field at a fixed length. IronCrypto's own construction: no standard
  defines it and nothing else interoperates with it. Encapsulation key 23,185
  bytes, ciphertext 23,361, decapsulation key 43,200. Checked against an
  independent transcription of the two SP texts
  (`scripts/gen_hybrid_kem_vectors.py`, Python standard library only) fed
  ACVP's ML-KEM-1024 vectors, the FrodoKEM designers' KAT file and
  Wycheproof's P-384 cases (`testvectors/mlkem1024-frodokem1344-ecdh-p384.json`);
  the whole encapsulation reproduces all three cases. Every received P-384
  point is validated; a tampered ML-KEM or FrodoKEM part decapsulates to a
  different key. Not FIPS approved. Ontology entry
  `mlkem1024-frodokem1344-ecdh-p384`, `available`, `not-approved`, with a
  self-test (the combiner against the transcription's answer); `TEST_COUNT` is
  145. Re-exported as `ironcrypto::hpke::mlkem1024_frodokem1344_p384`.
- **`recommend agree-key` answers the three-way hybrid where a policy rules out
  MLKEM1024-P384 and X-Wing but leaves two of its parts standing, one
  quantum-safe.** This is a changed requirement: post-quantum key agreement
  with Module-LWE excluded used to have no answer, and now answers the hybrid,
  from both rankings, with no alternative. Excluding `ec-discrete-log` under
  the CNSA 2.0 ranking, which also had no answer, now gives it too (it runs on
  ML-KEM-1024 and FrodoKEM). Under `--compat` with a classical floor of 192 or
  256 bits and Module-LWE excluded, the answer was X448 or ECDH P-521, and is
  now the hybrid. With plain LWE or Keccak excluded as well it is refused, and
  post-quantum key agreement again has no answer; excluding SHA-2, which its
  combiner uses, also takes it out. It is never the default
  and never the alternative, and an approved-only build leaves it out.
  `ic_fips::disable_assumption` agrees: with Module-LWE disabled the hybrid is
  allowed, and with plain LWE disabled as well it is refused.
- **SP 800-227** in the standards knowledgebase.

- **NIST's statement of 2026-12-03 in `Assumption::findings()`**, citing the
  NIST page: its assessment that it "remains confident in the security of our
  post-quantum cryptography standards", and its first action, on `module-lwe`
  and `module-sis`; its coming "revised and more aggressive deprecation
  timeline" for quantum-vulnerable standards, on `rsa`, `ec-discrete-log` and
  `ff-discrete-log`. Each has `reaches_implemented_parameters: false`. The
  statement names neither the research, the standards nor any algorithm, and
  the findings say so. SECURITY.md no longer says it is unrecorded.
- ic-ratchet: `Identity::sign_labelled` and `IdentityPublic::verify_labelled`,
  for an application's own signed messages (asked for by IronChat, for its
  contact cards). They sign through the identity's `Signer`, so keys IronKeys
  holds sign without being exported, and give the suite's wire form, with the
  low-`s` rule on ECDSA P-384. What is signed is the message behind a prefix
  that no signature ic-ratchet makes for itself carries, the suite id and a
  length-prefixed label of 1 to 255 bytes (`MAX_SIGNATURE_LABEL`), so an
  application signature can stand for no prekey, binding, mailbox key or
  identity set, and one made under one label verifies under no other. ic-ratchet is still
  not externally reviewed.
- ic-core: `ct::value_barrier`, an optimisation barrier for `u8`, `u16`,
  `u32`, `u64`, `i32` and `i64` that keeps its value in a register: an empty
  `nomem`, `nostack` assembly block on x86-64, x86, AArch64, 32-bit Arm and
  RISC-V, and `core::hint::black_box`, which stores its argument to the
  stack, on every other target (docs/CONSTANT_TIME.md, "Register-only value
  barrier"). It hides the value's range from the optimiser at that point; it
  does not stop the compiler spilling the value elsewhere.
- ic-ontology: **the `one-way-functions` assumption**, which every other
  assumption implies (`Assumption::implies`, `Assumption::falls_under`), so
  `ic recommend --without one-way-functions`, `Policy::without` and
  `ic_fips::disable_assumption` ask what is left if one-way functions do not
  exist, as they would not if P = NP. Every computational primitive is then
  taken as broken, every hybrid with it, and only the unconditional entries
  stand. With it, two planned entries with no code behind them:
  `one-time-pad` (Shannon 1949) and `wegman-carter-mac` (Wegman and Carter
  1981), secure against an unbounded adversary, each with critical
  constraints never to reuse a key and, under that threat model, to draw keys
  from a physical entropy source through an information-theoretic extractor
  rather than a DRBG, and a serious one to distribute keys out of band. Both
  papers enter the standards knowledgebase as literature. `shamir-gf256` and
  `poly1305` gain a serious constraint saying the same of their randomness:
  Shamir's `split` takes the caller's `RandomSource`, and `ic_drbg::Rng` is
  only computationally random. With the exclusion `recommend` answers no
  intent under the CNSA 2.0 ranking; under `--compat`, outside FIPS, it
  answers `authenticate-message` with Poly1305, through the generic fallback,
  and the planned entries are never named (they are not FIPS approved). With
  nothing excluded every answer is unchanged. No implementation was added.
  `ic ontology assumptions --json` gives each assumption's `implies`.

### Changed

- **`rests_on` and `affected_by` include `one-way-functions`** for every
  entry that rests on a hardness assumption, and the `restsOn` field of
  `ic ontology show --json` lists it last: `pkcs8-pbes2` now rests on
  `aes`, `sha-2` and `one-way-functions`. Code comparing those sets for
  equality has to allow for it; code intersecting them with an excluded set
  gets the right answer unchanged. Only the four unconditional entries rest
  on nothing.

- **`KnownButUnavailable` names only an algorithm a caller could rely on
  elsewhere**: an `experimental` entry, or a `planned` one that a published
  FIPS approves. An `excluded` entry, or a `planned` one with no published
  standard approving it, is now never named; such a policy gets
  `NothingSatisfiesPolicy`. No answer changes for the entries that existed in
  0.6.0, which never reached that path.
- **Composite ML-DSA cites RFC 10073.** draft-ietf-lamps-pq-composite-sigs-19
  was published as RFC 10073 in November 2026 with no change to an OID, a
  label, the prefix, `M'` or an encoding, and with the same Appendix E
  vectors: every field of the four cases this library implements was
  compared with `testvectors/composite-mldsa-draft19.json` and is equal
  (docs/FIPS.md). The ontology's standard `draft-ietf-lamps-pq-composite-sigs-19`
  is now `RFC 10073`, status current, and the four composite entries cite it;
  code matching on the old identifier has to change. `ic recommend` no longer
  says to pin revision 19. No signature logic changed, and the composites are
  still not approved-mode: the construction is not a NIST-approved scheme.
- **ML-DSA's rounding no longer leaves a sign mask on the stack.**
  `reduce_q`, `power2round` and `decompose` hid their masks' ranges with
  `black_box`, which stored each to the stack; on x86-64 the last four bytes,
  derived from the secret, stayed in the red zone after the call (found by
  IronProof's dead-stack check). They now use `ct::value_barrier`, and the
  compiled code has no stack access on x86-64, AArch64, Cortex-M or RISC-V.
  Outputs are unchanged; ML-DSA-65 verification measured about 8 percent
  faster on one machine, signing and key generation at parity.
- **X25519 scrubs the stack it used**, in `std` builds: `public_key` and
  `agree` overwrite 8 KiB below themselves on return (`ic_core::stack_scrub`),
  as ML-KEM, ML-DSA, KMAC and FrodoKEM do. Without it they left 400 to 1700
  secret-dependent bytes in dead stack, as deep as 4.6 KiB, on each of the
  three fields; with it, none below the caller's frame. Outputs are
  unchanged and the cost measured at parity. X448, ECDH and Ed25519 signing
  leave residue too and are not scrubbed yet (docs/CONSTANT_TIME.md,
  "Stack scrubbing after X25519").
- **`Choice` no longer leaves its bit on the stack.** `Choice::unwrap_u8`
  and `Choice::mask`, through which every `ct::select_*`, `cmov`, `cswap`,
  `verify` and `bool::from(Choice)` passes, hid their values with
  `black_box`, which stores each to the stack, where the last one stayed:
  one secret bit, and from `mask` its byte mask, after every table select,
  implicit rejection, OAEP padding check and tag comparison. They now use
  `ct::value_barrier`, `mask` with both of its barriers, and so does AES-KWP
  unwrap's padding mask. The core probes have no stack access on x86-64 or
  AArch64, no probe gained a branch on any target, and removing `mask`'s
  input barrier still brings back the Cortex-M0 branches it exists to stop.
  Outputs are unchanged; speed measured at parity (docs/CONSTANT_TIME.md,
  "`Choice` in registers").
- **The NIST curves and Ed448's encoding leave fewer secrets on the stack.**
  Their optimisation barriers on secret-derived values -- carries and
  borrows, the digit-sign and zero-digit masks, each word `Field::cmov`
  selects from a secret table entry or the accumulator, the identity masks of
  the point additions, the divsteps' decisions and signs when inverting
  ECDSA's nonce -- were `black_box`, which stored each to the stack, where
  the last stayed after the operation returned. They now use
  `ct::value_barrier`. `Field::cmov` also barriers each word it writes, so the
  select stays scalar as before, and P-256's x86-64 additions barrier the OR
  they test for zero, so their identity test does not move to `movmskps`. The compiled
  probes have no new branch or indexed load, and fewer stack operands on
  x86-64 and AArch64. The table scans' one-hot masks (`masks_for`, 128 bytes
  encoding the last digit) are unchanged and still stay on the stack
  (docs/CONSTANT_TIME.md, "NIST curves and Ed448: register barriers").
  Outputs are unchanged. ECDSA P-256 and P-384 signing, ECDH P-256 and
  P-384 and X448 measured at parity; ECDH P-521 about 10 percent faster on
  one machine.
- **X448, ECDH, ECDSA, Ed25519 and Ed448 signing scrub the stack they
  used**, in `std` builds, as X25519 does: X448's `public_key` and `agree`;
  ECDH's `public_key`, `public_key_compressed`, `agree` and
  `PreparedPublicKey::agree` and ECDSA's `public_key`,
  `public_key_compressed` and `sign`, on every prime curve; Ed25519's
  `public_key` and `sign` and `Ed25519Key`'s `from_seed` and `sign`; Ed448's
  `sign` and `Ed448Key::sign_with_context`. Without it they left 600 to
  15 500 secret-dependent bytes in dead stack, as deep as 41 KiB (ECDSA
  P-384 signing); with it, none below the caller's frame, on the IFMA,
  MULX/ADX, portable and 32-bit-limb paths. The size is per operation and
  curve, 8 to 64 KiB, by measurement. A new test,
  `ic-ec/tests/stack_scrub.rs`, fails if a scrub stops running. Without
  `std`, Ed25519 now wipes its expanded-seed and nonce hashes and ECDH its
  encoded shared secret. Outputs are unchanged and the cost measured at
  parity. `Ed448::public_key` and `Ed448Key::from_seed` are not scrubbed
  yet (docs/CONSTANT_TIME.md, "Stack scrubbing after the other
  elliptic-curve operations").
- **RSA private operations scrub the stack they used**, in `std` builds:
  `RsaPrivateKey::raw_private`, behind every signature and decryption,
  overwrites 32 KiB below itself on return (64 KiB for a modulus above 4096
  bits), and OAEP decryption 8 KiB more after decoding. Without it they left
  the reductions of the input modulo the primes, the half-results and the
  last window's select masks in dead stack: 380 to 12 400 key-dependent
  bytes, as deep as 28 KiB (44 KiB at 8192 bits); with it, none below the
  caller's frame. The CRT intermediates are also wiped as they go out of
  scope, in every build, and so is a result the CRT check withholds.
  Outputs are unchanged and the cost measured at parity
  (docs/CONSTANT_TIME.md, "Stack scrubbing after the RSA private
  operation").
- **RSA, ML-KEM and FrodoKEM barriers no longer store secrets to the
  stack.** RSA's exponent window digit (the private exponent's bits, also
  FFDH's), its Montgomery final-subtraction bit, ML-KEM's `compress` and
  `reduce_12` and FrodoKEM's error sampler and ciphertext comparison now use
  `ct::value_barrier` in place of `black_box`. RSA's one-hot select masks
  keep a memory barrier but no longer get a stack copy of their own, and are
  wiped after each table read. The compiled-code probes pass on all nine
  targets; outputs are unchanged and speed is at parity
  (docs/CONSTANT_TIME.md, "Register-only barriers in RSA, ML-KEM and
  FrodoKEM").
- **`Ed448::public_key` and `Ed448Key::from_seed` scrub the stack they
  used**, in `std` builds, 8 KiB, as Ed448 signing does. They left 3.4 to
  3.7 KiB of secret-dependent residue; now none below the caller's frame,
  on the four x86-64 builds measured. `tests/stack_scrub.rs` covers them.
- **ECDSA signing needs far less stack.** RFC 6979's HMAC states were
  inlined into `sign`'s frame, one per MAC, about 21.7 KiB on P-384, above
  the scalar multiplication. The nonce derivation is now a separate frame
  holding one keyed state, popped before the multiplication. Peak stack of
  `sign`, release builds: P-384 from 26 856 to 11 280 bytes on Cortex-M4
  (thumbv7em, no `std`) and from 41 431 to 21 623 bytes on x86-64; P-521
  from 29 864 to 12 600 and 26 855 to 11 823; P-256 from 6 752 to 4 040
  and 13 295 to 10 991. The `std` scrub after signing on curves wider than
  256 bits drops from 64 KiB to 32 KiB, by measurement. Signatures are
  unchanged (RFC 6979 vectors) and the cost measured at parity.
- **Without `std`, ECDH and ECDSA wipe the secret scalars they hold**:
  the private scalar, and in signing the nonce, its inverse, `r*d` and
  `e + r*d`, and in ECDH the shared x-coordinate, each by volatile stores
  as it leaves scope, on every return path. The scalar types stay `Copy`;
  a guard (`Wiped`) does the wipe. It clears those variables' own storage,
  not copies the compiler made in registers or other frames
  (docs/CONSTANT_TIME.md, "ECDSA signing's stack depth and the NIST
  scalars without `std`").
- **The NIST table scans' one-hot masks no longer stay on the stack.**
  `masks_for`'s 128-byte array (256 for P-256's generator table), which
  encodes each secret digit's magnitude, is now `ScanMasks`: built in place,
  read by reference, and wiped with volatile stores as soon as the scan has
  read it, in every caller and in builds without `std`. The portable scans
  no longer copy it either. The AVX2 and IFMA scan kernels, the P-256 one
  among them, are unchanged and get the same address. ECDSA P-256 and P-384
  signing and ECDH P-256, P-384 and P-521 measured at parity
  (docs/CONSTANT_TIME.md, "NIST probe gaps and the scan masks").
- **Compiled-code probes for the NIST barriers that had none**:
  `ct_p256_add_unequal` and `ct_p256_add_affine_or_keep` (the generic
  additions' identity masks), the P-256 and P-384 divsteps inversions on
  aarch64 as well as x86-64 (the Rust `hdstep` and `divstep`), and
  `ct_p384_mul_scalar_start` (P-384's top digit under `top_zero`, now
  `p384_x86::start`). `check-ct.py` passes on all nine targets with no
  ceiling raised.
- **ic-core: `codec::{hex, unhex, b64, unb64}` are available with only the
  `alloc` feature**, not only with `std`. Same functions, same results.
- **The constant-time audit's "constant memset" rule also accepts a
  destination set by `mov %rsp`**, a buffer at the stack pointer itself
  (offset zero), beside `lea imm(%rsp)`; length and value must still be
  constants. A destination copied from any other register is still refused,
  and a new test holds it to that (docs/CONSTANT_TIME.md).
- **`scripts/check.sh` runs 16 crates' tests without `std`**, in a new
  "tests without std" step; before, only the library was built without it,
  and ic-mldsa's tests had stopped compiling there unnoticed. Library code is
  unchanged.

## 0.6.0

CNSA 2.0 is the default: CNSA 2.0 first, post-quantum fallback, never
classical key establishment alone and never a lattice scheme alone. This
breaks code that builds `ic_ontology::Policy` with a struct literal naming
every field, and changes what `recommend`, `ic_drbg::Rng` and
`ic_rustls::provider()` do, so it needs a minor version. It follows NSA's
CNSA 2.0 profile and advisory PP-26-4956; IronCrypto is not CMVP validated.

Two crates are new, `ic-ratchet` and `ic-ffi`, so there are twenty-five.
The self-tests number 142 (`TEST_COUNT`), 89 in an approved-only build;
0.5.0 had 129 and 85.

### Breaking

- **`ic_ontology::Policy` gains a public field, `prefer`**, an
  `ic_ontology::Preference`: `Cnsa2` (the default) or `Compat`. A struct
  literal naming every field fails with E0063; add `..Policy::DEFAULT`.
- **`recommend` answers from the CNSA 2.0 profile with no flags.**
  `Policy::DEFAULT`, `POST_QUANTUM` and `FIPS_APPROVED` now rank by
  `Preference::Cnsa2`:

  | intent | 0.5.0 default | now |
  |---|---|---|
  | encrypt-message | ChaCha20-Poly1305, or AES-256-GCM with AES instructions | AES-256-GCM on any CPU |
  | hash-data | SHA-256 | SHA-384 (SHA-512 under `POST_QUANTUM`) |
  | authenticate-message | HMAC-SHA-256 | HMAC-SHA-384 |
  | derive-key | HKDF-SHA-256 | HKDF-SHA-384 |
  | hash-password | Argon2id | PBKDF2-HMAC-SHA-512 |
  | generate-random | HMAC\_DRBG SHA-256 | HMAC\_DRBG SHA-512 |
  | agree-key | X25519 | MLKEM1024-P384 |
  | sign-data | Ed25519 | ML-DSA-87 + ECDSA P-384 composite |

  `ic recommend`, the MCP `crypto_recommend` tool and
  `ironcrypto::recommend` follow. `--post-quantum` gives the same answers,
  except SHA-512 for hashing: the registry rates SHA-384 at 96 bits against a
  quantum adversary, under that policy's 128-bit floor. The rejected
  alternatives name X-Wing (X25519MLKEM768) and the ML-DSA + EdDSA composites
  as the post-quantum fallback, not the default.
- **Under `FIPS_APPROVED`, or in an approved-only build, agree-key answers
  ECDH P-384 and sign-data ECDSA P-384 with SHA-384**, approved and CNSA
  1.0's (Table II), flagged not quantum-safe, where 0.5.0 answered P-256.
  Neither hybrid is approved-mode and the default never answers a lattice
  scheme alone. The rationale says so and how to reach CNSA 2.0: pair with
  ML-KEM-1024 (an SP 800-56C combination, such as SecP384r1MLKEM1024 in
  TLS) or ML-DSA-87 (sign with both, require both); the new
  `ic_ontology::select::decline_reason` returns that text, and the two
  entries gain the serious constraints `pair-with-ml-kem-1024` and
  `pair-with-ml-dsa-87`. `Recommendation::quantum_safe()` and the JSON
  field `quantumSafe` carry the flag; `ic recommend` prints
  `(not quantum-safe)` after the name. The status stays `ok`. Nothing
  weaker than P-384 is answered: with P-384 ruled out, or under a quantum
  floor, it is `impossible`. The other intents answer as before, with CNSA
  2.0's choices.
- **`ic_drbg::Rng` runs HMAC\_DRBG over SHA-512**, not SHA-256, so that what
  `ic recommend generate-random` names is what `Rng::from_os` runs. Output
  for a given seed changes; nothing that seeds from the OS can tell.
  `HmacDrbgSha256` is still there.
- **`ic_rustls::provider()` is CNSA 2.0 first, TLS 1.3 only.** Key exchange
  offers SecP384r1MLKEM1024, then X25519MLKEM768 and SecP256r1MLKEM768, and
  no classical group; cipher suites are `TLS13_AES_256_GCM_SHA384`, then
  `TLS13_CHACHA20_POLY1305_SHA256`, and no AES-128. A peer offering only
  classical groups, or only TLS 1.2, is refused. Classical certificates still
  verify, and ECDSA P-384 is now first among the schemes advertised.
  `default_kx_groups()` and `default_cipher_suites()` return the new lists.
  `ic-rustls` now depends on `ic-mlkem`, a workspace crate, for the default's
  ML-KEM. This is the server default: servers stay post-quantum only.

- **`ic_sig::composite::sign` returns the length it wrote**
  (`Result<usize>`, was `Result<()>`), and takes a buffer of at least
  `signature_len()`, the longest. The new ECDSA P-384 composite's ECDSA
  half is DER, so its signatures vary in length; `signature_len()` is the
  maximum (4731 for it). Callers that ignored the `Ok(())` must now slice
  the signature to the returned length.

- **`recommend` under `--post-quantum` (`Policy::POST_QUANTUM`) answers
  sign-data with the ML-DSA-87 + ECDSA P-384 composite**
  (`mldsa87-ecdsa-p384-sha512`), where 0.5.0 answered the ML-DSA-87 + Ed448
  composite: CNSA 2.0 names P-384 for the classical half and no EdDSA.
  The Ed448 composite is a rejected alternative, and `--post-quantum
  --compat` still answers it.

### Added

- **`Sealer::derive` and `Opener::derive`: a session key per opening, for
  at-rest stores that can be restored or cloned.** A store that persists the
  counter of a `Sealer` and is then restored from a backup, or cloned, resumes
  from a counter the original has passed and reuses nonces under one key, which
  under GCM leaks the authentication subkey. `Sealer::derive::<K>(master, rng,
  label)` draws a 32-byte salt from the caller's `RandomSource`, derives the
  session key with HKDF-SHA-384 (IKM the master key, salt the drawn salt, info
  a crate label, the AEAD's identifier and the caller's label, each with a
  two-byte length prefix), runs the counter nonces under it and returns the
  salt to keep beside the data; `Opener::derive::<K>(master, salt, label)` is
  the reading side. A restored copy derives with a new salt and so a new key,
  unless salts collide (about opens^2 / 2^257); the master key never encrypts;
  the derived key is `Zeroizing`. It works for every 12-byte-nonce AEAD whose
  key is at most 32 bytes. The KDF is a type parameter, `ic_kdf::Hkdf<
  ic_mac::HmacSha384>`, only because `ic-kdf` depends on `ic-cipher`; any
  other is refused. The ontology's nonce constraint, `ic_ontology::RULES`,
  `AGENTS.md` and the README now name it as the answer for such stores.
  `ic-cipher` gains `ic-kdf` and `ic-mac` as dev-dependencies, for its tests
  and documentation example; its own dependencies are unchanged.

- **`ic_kdf::ssh`: the SSH key derivation (RFC 4253 section 7.2, SP 800-135
  Rev. 1 section 5.2).** `derive(hash, k, h, letter, session_id, out)` over
  `ic_kdf::Sha2` (SHA-224, -256, -384, -512; no SHA-1), writing any length
  into the caller's buffer and extending past one digest as section 7.2
  prescribes. `K` is taken as the key exchange encodes it, an `mpint` or a
  `string` with its length prefix, because the two encodings hash
  differently and only the protocol layer knows which its method uses; a
  prefix that does not state the length of the rest, as a raw shared secret
  would not, is refused with `MalformedEncoding`. Checked against every
  SHA-2 record of NIST CAVP's SP 800-135 SSH vectors (80 records, 480 keys),
  and the extension against NIST's 20 SHA-1 records through a test-only
  SHA-1, the only published keys longer than a digest. Approved, with a
  CAST and an ontology entry, `ssh-kdf`. For IronSecureShell, which takes its crypto from here.
- **`ic_kdf::x963`: the ANSI X9.63 KDF (SP 800-135 Rev. 1 section 4.1).**
  `derive(hash, z, shared_info, out)`: `HASH(Z || counter || SharedInfo)`
  with a 32-bit big-endian counter from 1, over the same `ic_kdf::Sha2`, to
  any length up to `hashlen * (2^32 - 1)`. CMS uses it for ECDH key
  agreement (RFC 5753) and for X25519 and X448 (RFC 8418 section 2.1).
  Checked against every SHA-2 record of NIST CAVP's SP 800-135 X9.63
  vectors (80, up to five blocks) and an in-test transcription. Approved,
  with a CAST and an ontology entry, `x963-kdf` (standards RFC 5753 and RFC 8418 added). For IronSecureMail.
- **`ic_cipher::openssh::ChaCha20Poly1305`: `chacha20-poly1305@openssh.com`,
  SSH's ChaCha20-Poly1305 packet cipher.** `new(key)` takes the 64 bytes
  the SSH KDF derives for one direction (the first 32 for the payload and
  Poly1305 key, the second 32 for the length); `decrypt_length(seq,
  [u8; 4])` reads a packet's length before the rest arrives, unauthenticated
  as the protocol requires; `seal(seq, packet, &mut tag)` encrypts the whole
  binary packet in place and writes the tag; `open(seq, packet, &tag)`
  checks the tag in constant time before decrypting, and clears the packet
  on a mismatch. The sequence number is the nonce and comes from the caller,
  which keeps the count. It runs the library's one ChaCha20 under RFC 8439's
  nonce `00000000 || seq_be64`, which equals djb's 64-bit-counter layout
  for packets shorter than 2^32 blocks; a test shows the two agree below
  that bound and differ at it. No standard vectors exist. It is checked
  against the worked example of draft-ietf-sshm-chacha20-poly1305-04
  Appendix A (also the CAST), an in-test transcription of djb's ChaCha20
  and of OpenSSH's description at seven sequence numbers and eight packet
  lengths, and the draft's intermediate matrices. Not approved: an
  approved-only build leaves it out. Ontology entry
  `chacha20-poly1305-openssh` (standard draft-ietf-sshm-chacha20-poly1305-04
  added) and a CAST. For IronSecureShell.
- **AES Key Wrap at every key size, checked against NIST CAVP.** All six
  of `ic_cipher::Aes{128,192,256}Kw` and `Aes{128,192,256}Kwp` now have a
  CAST and an ontology entry: `aes-192-kw` (RFC 3394 section 4.4) and
  `aes-128-kwp` (CAVP `KWP_AE_128` COUNT 0) are new, and `aes-256-kwp`'s
  CAST, which was a round trip, is now CAVP `KWP_AE_256` COUNT 0.
  Every record of the
  twelve forward-cipher KW and KWP files of NIST CAVP's SP 800-38F vectors
  is run: 3,000 wrapped and unwrapped, KWP's one-semiblock inputs (8 and 64
  bits) among them, and 3,000 unwrapped, of which the 600 marked `FAIL` are
  refused. CMS (RFC 3565, RFC 5649) uses all six. For IronSecureMail.

- **HPKE with DHKEM(P-256, HKDF-SHA256), and recipient keys held in
  hardware.** `ic_hpke::p256` is RFC 9180's KEM `0x0010` with HKDF-SHA256
  over AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305, base mode, the same
  shape as `p384`: `KeyPair` (`generate`, `from_private`, `derive`),
  `setup_sender`, `setup_sender_with_ephemeral`, `setup_receiver`, and the
  `HpkeP256` CAST, RFC 9180 appendix A.3.1's first encryption. For a
  private key that never leaves a secure element -- the iOS Secure Enclave is
  P-256 only -- `ic_hpke::DhPrivate` asks for the one thing decapsulation
  needs, a raw Diffie-Hellman (X25519's output, or the x-coordinate the
  Enclave's `ECDHKeyExchangeStandard` returns), and
  `setup_receiver_with(enc, &key, info, aead)` does the rest for X25519,
  P-256 and P-384: it checks `enc`'s length and, for the NIST curves, that it
  is an uncompressed point on the curve, before the key sees it; refuses a
  result that is not exactly `Kem::dh_len()` bytes, and an all-zero X25519
  one; and wipes the result. Every in-memory `KeyPair` implements the trait,
  and the three suites' `setup_receiver` functions now run through it. An
  adapter over `ironkeys::KeyAgreement` converts its DER
  `SubjectPublicKeyInfo` with `ic_pkix::PublicKeyInfo::from_der`.
  `EcdhP256::validate_public_key` and `EcdhP384::validate_public_key` are the
  ECDH peer-key checks on their own. Checked against every base-mode vector
  the CFRG publishes for the suite -- 3 setups, 771 encryptions, 9 exports
  (`testvectors/hpke-p256.json`, transcribed by
  `scripts/gen_hpke_p256_vectors.py` with both sources pinned by digest, two
  of the three cases also compared with RFC 9180 appendices A.3.1 and A.5.1)
  -- through the in-memory receiver and through a hardware-modelled key
  whose public key is only DER and whose ECDH is `ic_ec`'s directly; the
  X25519 and P-384 files open through it too. Not FIPS-approved, as the
  P-384 suite is not. One more CAST.

- **`ic-ratchet`: end-to-end messaging, PQXDH and the Triple Ratchet.** A new
  crate for one-to-one encryption between people and agents (IronChat's
  layer), built from Signal's public-domain specifications -- PQXDH revision
  3, the Double Ratchet revision 4 with its Sparse Post-Quantum Ratchet and
  Triple Ratchet, and the ML-KEM Braid revision 1 -- not from libsignal, and
  not wire-compatible with Signal: identities are separate Ed25519 and X25519
  keys bound by a signature (no XEdDSA), every protocol string is new, every
  prekey is signed, and a hash of the whole handshake transcript goes into the
  key derivation. ML-KEM-1024 in both the handshake and the Braid;
  ChaCha20-Poly1305 with keys and nonces derived per message from the message
  key and a random salt, so a state restored from a backup cannot repeat one;
  header encryption always on; MAX_SKIP 1000, at most 2000 stored skipped
  keys, erased after eight ratchet steps. `encrypt`, `decrypt` and `accept`
  return a `Pending` whose only exit is `commit`, which hands the app the
  sealed next state and releases the ciphertext or plaintext only if storing
  it succeeded. Sealed sender over X-Wing names the session, so a recipient
  does one lookup; QR provisioning over MLKEM1024-P384 with an eight-digit
  confirmation code; safety numbers over both keys of both identities;
  identity keys reached through `ic_core::sig::Signer` and a `KeyAgreement`
  trait shaped like IronKeys'. The specifications publish no test vectors:
  every key derivation, and PQXDH end to end from the responder's secrets, is
  checked against an independent transcription on HMAC-SHA256; the rest by
  property tests. Ten gaps and inconsistencies in the specifications are
  recorded, with how each is closed, among them `KDF_SCKA_CK`'s printed
  recommendation, which uses neither of its inputs. Registered as
  `ic-ratchet-pqxdh-triple` (new class `secure-messaging`, not FIPS-approved,
  empty under `ic_approved_only`) with the new intent `e2ee-messaging`, the
  three Signal documents in the standards knowledgebase, a CAST, the
  SBOM, the facade (`ironcrypto::ratchet`), the hostile-input suite and the
  compiled examples.
  **Not yet externally reviewed.** It is released without an external
  review, and says so in its documentation; IronChat will not carry real
  messages over it until one has been done.

- **`ic-ratchet`: a CNSA 2.0 suite, and the default.** Following the
  recommendations of CNSA 2.0 (CSA PP-26-4956), new identities, prekey stores
  and sessions use ECDH P-384 for PQXDH and the DH ratchet, ECDSA P-384 with
  SHA-384 (low-s, deterministic) for every signature, ML-KEM-1024, SHA-512
  for the hash, HKDF and HMAC, AES-256-GCM for ENCRYPT, HENCRYPT and state
  blobs, and MLKEM1024-P384 for sealed sender (never ML-KEM-1024 alone; its
  SHA3-256 combiner, which CNSA 2.0's Table I does not list for general use,
  is recorded as a gap under owner decision D4). The X25519 suite remains as
  the post-quantum fallback for peers without a P-384 identity; nothing is
  classical-only in either. The suite is bound into every encoding (a suite
  code byte in identities, mailbox keys, envelopes, sealed envelopes and the
  blob's authenticated header) and every protocol string, and parts of
  different suites are refused with `SUITE_MISMATCH`. `SuitePolicy::
  Cnsa2Exclusive`, through `initiate_with_policy`, `accept_with_policy`,
  `from_blob_with_policy` and `select_bundle`, refuses the fallback with
  `SUITE_REFUSED`; `SuiteError::kind_of` types both. `Session::suite()` and
  `suite_report().to_json()` say which suite a session reached, and for the
  fallback why and what the peer can do to reach CNSA 2.0. Safety numbers
  bind the suite. PQXDH names only curve25519 and curve448, so P-384 and
  ECDSA are deviations: the crate documentation argues, item by item, that
  each assumption of PQXDH's security analysis still holds, and says what does
  not carry over (the published proofs were not re-run for P-384 and ECDSA,
  and authentication stays classical, with ECDSA P-384 kept in place of
  CNSA 2.0's ML-DSA-87 by owner decision D3). Not wire-compatible with the
  earlier `ic-ratchet` branch. No vectors exist for the suite and none were
  invented: the independent transcription now runs for both suites with the
  parameters substituted, and every session property test runs for both.
  Registered as `ic-ratchet-cnsa2` (strength 192 classical, 128 quantum; not
  FIPS-approved), which `ic recommend e2ee-messaging` now names first, with
  the X25519 suite as the alternative, and a CAST.

  Migrating code written against the earlier branch: `SoftwareIdentity::
  generate` and `PrekeyStore::new` now make CNSA 2.0 parts; for the X25519
  suite call `SoftwareIdentity::generate_suite(Suite::X25519, rng)` and
  `PrekeyStore::with_suite(Suite::X25519, device)`. Identity and key fields
  are variable-length (`IdentityPublic::to_bytes` returns a `Vec`,
  `signing_key()` and `agreement_key()` replace `ed25519()` and `x25519()`,
  `IdentityPublic::encoded_len(suite)` and `SoftwareIdentity::
  secret_len(suite)` replace the `LEN` constants, and `from_secret` takes a
  slice whose first byte is the suite code). `EnvelopeKind` carries the
  suite. Formats change: envelopes gain a suite byte; state blobs, sealed
  envelopes, safety numbers (the scannable form begins with 2) and
  provisioning (SHA-384 key hash, a 65-byte QR) are version 2. Blobs and
  provisioning messages from the earlier branch are refused, not misread.

- **`ic-ratchet`: identity sets.** A user who must reach contacts of both
  suites holds one identity per suite and publishes them as an
  `IdentitySet` (`IdentitySet::sign`, `parse`, `to_bytes`): one or two
  members, sorted by suite code, each suite once, and a signature from every
  member over the whole canonical encoding under its own suite's scheme and a
  label naming its suite. `parse` refuses a non-canonical encoding, trailing
  bytes and any missing or bad signature with typed constants
  (`SET_MALFORMED`, `SET_DUPLICATE_SUITE`, `SET_NOT_CANONICAL`,
  `SET_TRAILING_BYTES`, `SET_BAD_SIGNATURE`), so a member cannot be stripped,
  swapped or added. `strongest_common` picks the best suite two sets share
  under a `SuitePolicy`, and `select_bundle_for_set` takes only that suite's
  bundle from the set's own member, never a weaker one in its place
  (`SET_BUNDLE_MISMATCH`). `safety_number_set` (version 3) covers every suite
  and key of both sets, in the existing display and scannable forms. The rule
  that a contact once seen with a CNSA 2.0 member is never accepted on the
  X25519 suite is documented and left to the app's contact store, with
  `IdentitySet::has` and `Session::suite` to enforce it. Tested against the
  rules (no vectors exist): the test builds unsorted, duplicated and
  part-signed encodings with valid signatures itself and shows each refused;
  five break checks are recorded in `docs/FIPS.md`. Three new ontology
  constraints on both ic-ratchet entries.

- **`ic-mlkem`: incremental encapsulation.** `encapsulate1` (from the key's
  seed and hash alone: the first ciphertext part and the shared secret) and
  `encapsulate2` (the second part, once the key's vector arrives), as the
  ML-KEM Braid needs. Tested equal to `encapsulate` byte for byte, ciphertext
  and shared secret, on random keys; `encapsulate2` refuses a key whose hash
  or seed is not the one the first half used, and one with a coefficient at
  or above q.

- **RSA to 8192 bits.** `ic_rsa` verifies, signs (PKCS#1 v1.5 and PSS),
  encrypts and decrypts with OAEP, and generates keys, from 2048 to 8192
  bits; a public key may be any length in that range, and `generate` takes
  multiples of 128. Nothing below 2048, and still no RSAES-PKCS1-v1_5. The
  arithmetic is written once over a capacity of `L` words
  (`FixedUint<L>`, `FixedModulus<L>`): 64 words, up to 4096 bits and every
  prime, as before, and 128 words for a modulus of 4097 to 8192 bits, so an
  8192-bit key's CRT halves run on the existing 2048-bit kernels and only
  the operations modulo `n` run at 128 words (the width-generic MULX/ADX
  code, or CIOS). A wide public key holds only `n` and finds `R^2 mod n` by
  long division per operation, so `RsaPublicKey` stays 1056 bytes and
  `Copy`, and `RsaPrivateKey` shrinks from 5200 to 4688 bytes (a CRT key
  no longer stores `d`). Up to 4096 bits the compiled RSA probes are
  unchanged with every function they call, and the deepest stack falls,
  measured by the bench's stack painting (`ic-bench stack rsa`): signing
  30.4 to 18.1 KiB, OAEP decryption 32.1 to 19.8, key generation 61.6 to
  59.5, 2048-bit verification 8.3 to 7.0; 3072/4096 verification is within
  64 bytes, and parsing a public key rises 8.6 to 9.8, the bench closure
  holding the key once more now that `from_components` is not inlined into
  it. At 8192 bits: signing 43.0 KiB, verification 21.2, generation 76.9.
  `invert_vartime` gained the carry its halving lost at a full-capacity
  modulus, which used to decline a 4096-bit prime. New probes
  `ct_rsa_select_8192` and `ct_rsa_cios_8192`. Verification at 8192 and
  OAEP decryption at 2048 to 8192 are checked against Wycheproof; there are
  no published vectors for PSS, signing, generation or 6144 bits at these
  sizes, which property tests cover instead (docs/FIPS.md). `ic-sig` and
  `ic-rustls` take 8192-bit keys and certificates.

- **Composite ML-DSA-87 + ECDSA P-384 (`id-MLDSA87-ECDSA-P384-SHA512`).**
  `ic_sig::composite::Composite::MlDsa87EcdsaP384Sha512`, from
  draft-ietf-lamps-pq-composite-sigs-19: ML-DSA-87 and ecdsa-with-SHA384 on
  P-384 over the draft's message representative, both required. It works
  through SPKI, PKCS#8, certificates, `ic_sig::verify` and
  `SoftwareSigner`. Checked against the draft's Appendix E case, and each
  half separately by an independent transcription. Compiled out of
  approved-only builds and marked NotApproved: the parts are approved, but
  the construction is a draft. New `composite::generate` and
  `composite::private_key_from_parts`. `composite::sign` now returns the
  length it wrote (under Breaking). One more self-test, not in an
  approved-only build.

- **Disabled assumptions honoured outside FIPS mode.**
  `ic_fips::assumption_allowed` and `ic_fips::check_assumptions` answer in
  any state of the module, re-exported as `ironcrypto::assumption_allowed`,
  and `ironcrypto::recommend` applies the disabled set itself. `ic-rustls`
  now honours `disable_assumption`. Providers leave out what rests on a
  disabled assumption, and key exchanges, signers and verifiers refuse it at
  use time. Disabling is still one-way.

- **`ic_rustls::cnsa2_provider`**: TLS 1.3, TLS13_AES_256_GCM_SHA384,
  SecP384r1MLKEM1024 and ECDSA P-384/SHA-384, and nothing else. It loads
  only P-384 keys. It implements the recommendations of NSA's advisory
  PP-26-4956 for TLS, and is not a validated or NSA-approved product. A test
  fails if it offers or accepts anything outside that list. It is also run
  against OpenSSL 3.5.9.

- **`Policy::compat`, `Preference::Compat` and `ic recommend --compat`**
  (MCP: `compat: true`): the rankings from before, unchanged.
- **`ic_rustls::compat_provider` and `arc_compat_provider`**: the default
  from before (X25519, P-256 and P-384, all nine suites, TLS 1.2), as the
  named opt-out. `classical_kx_groups()` returns its groups.
  `hybrid_preferred_provider`, `hybrid_provider` and `post_quantum_provider`
  keep their suites, AES-128 included.
- **`ic_rustls::client_provider` and `arc_client_provider`, for the client
  side only**: `provider()`'s hybrids and suites first, then classical key
  exchange (P-384, X25519, P-256) for a server that offers no hybrid, and
  TLS 1.2 with ECDHE and AES-256-GCM or ChaCha20-Poly1305 as a last resort
  (no AES-128, no CBC, no RSA key transport). `client_kx_groups()` returns
  its groups. Every classical connection is reported not quantum-safe.
- **`ic_rustls::diagnostics`**: `assess` reads a finished connection and says
  whether it reached the CNSA 2.0 choice (`cnsa-2.0`), fell back to another
  hybrid, suite or a classical peer certificate (`pq-fallback`), or ran
  classical key exchange (`not-quantum-safe`), with what was negotiated, why,
  and what the peer can enable; `quantum_safe()` and `to_json` (with
  `quantumSafe`) carry it. It never alters what is sent.
- `ironcrypto` documents the defaults; `ic-hpke`'s example names
  AES-256-GCM and points to `mlkem1024_p384`.

- **Composite ML-KEM with ECDH, experimental (an IETF draft).**
  `ic_hpke::composite_kem`, from draft-ietf-lamps-pq-composite-kem-23:
  `id-MLKEM1024-ECDH-P384-SHA3-256` (1.3.6.1.5.5.7.6.63), the CNSA 2.0 KEM
  with CNSA 1.0's key agreement, and `id-MLKEM768-ECDH-P256-SHA3-256`,
  `id-MLKEM768-ECDH-P384-SHA3-256` and `id-MLKEM1024-ECDH-P521-SHA3-256`.
  These are the KEMs a CMS `KEMRecipientInfo` (RFC 9629) names to encrypt to
  a hybrid recipient. Key generation, the draft's public- and private-key
  encodings (the ML-KEM key or 64-byte seed, then the uncompressed point or
  an RFC 5915 `ECPrivateKey`), encapsulation, decapsulation, and
  `validate_public_key` for a certificate's key: FIPS 203's modulus check and
  SP 800-56A full validation of the point. The combiner is the same code as
  MLKEM1024-P384's, called with each composite's label. Checked against the
  draft's Appendix G vectors and Appendix F combiner examples, with
  encapsulation rebuilt by transcription. Marked experimental in its
  constraints because the draft may still change, and NotApproved; compiled
  out of approved-only builds. Under CNSA 2.0 the SHA3-256 combiner is
  outside Table I, and the draft has no SHA-384 variant; the ontology records
  that as a constraint. Four more self-tests, not in an approved-only build.

- **`ic-ffi`, a C ABI, and a React Native module skeleton over it.** A new
  crate, the twenty-fifth, for callers that are not Rust: ML-DSA-87 (key
  pair from a 32-byte seed, signing hedged by default or deterministic,
  verification), ECDSA P-384 with SHA-384 (keys from a scalar, refused
  rather than reduced outside `[1, n-1]`; SEC1 compressed and uncompressed
  public keys; RFC 6979 signing normalized to low-s; verification), the two
  side by side with both required, the draft-19 composite
  `id-MLDSA87-ECDSA-P384-SHA512` through `ic_sig::composite`, seeds from
  `ic_drbg::Rng::from_os()`, and a version and capability query. Caller
  buffers with explicit lengths and `IC_*_LEN` constants, integer status
  codes, outputs zeroed on failure, overlaps refused, and no panic across the
  boundary (`catch_unwind` with `std`, the `extern "C"` abort otherwise).
  Built as `staticlib`, `cdylib` and `rlib` (`libironcrypto_ffi`), with a
  `no_std` core. The header, `crates/ic-ffi/include/ironcrypto_ffi.h`, is
  written by hand, and a test parses it and requires every function,
  parameter, constant and value to match the Rust. An optional `jni` feature
  adds hand-declared JNI entry points for Android, run in the tests against a
  stand-in for the VM. Checked through the C ABI against RFC 6979 A.2.6,
  NIST's ACVP ML-DSA-87 vectors, Wycheproof's ML-DSA-87 files and the
  composite draft's Appendix E. `bindings/react-native/` holds the
  TypeScript API, the Kotlin and Swift glue, a module map and build scripts:
  **unbuilt, untested and unpublished**. New ontology capability `c-abi`.
  See `docs/FFI.md`.

### Changed

- **The advisories `README.md` and `SECURITY.md` map are now only those about
  cryptography.** Removed CISA's 2026-11-30 alert *Defending Against Malicious
  Use of Agentic Offensive Frameworks* and the 2026-12-02 *Defense Critical
  Infrastructure Community Coordination Guide*, neither of which concerns
  cryptography. Added, quoted and mapped:
  - the UK NCSC's statement of 2026-12-02, *NCSC advises urgent action on
    migration to post-quantum cryptography*, and its blog of 2026-12-03,
    *Cryptographic agility: part of your PQC migration*;
  - NIST's statement of 2026-12-03, *NIST Statement on Implications of Recent
    Research on Cryptographic Security*: confident in its post-quantum
    standards after assessing the research Anthropic reported, it asks
    organizations to "aggressively accelerate" the transition and announces
    a more aggressive deprecation timeline, not yet published. It is not yet
    recorded in `Assumption::findings()`;
  - Microsoft's *PQC Requirements for UEFI Secure Boot on Windows Devices*,
    which names MLDSA87-ECDSA-P384-SHA512 (OID 1.3.6.1.5.5.7.6.49), the
    composite `ic_sig::composite` implements. Its prefix, labels and OIDs were
    checked against RFC 10073, which the code does not yet cite;
  - Koblitz and Menezes, *A Riddle Wrapped in an Enigma* (ePrint 2015/1018;
    abstract only), and Anthropic's *Claude reveals ECDSA curve origins*. An
    independent transcription of the post's recipe regenerates the P-256,
    P-384 and P-521 seeds as NIST SP 800-186 publishes them. No code changes.
- **iOS and Android are gated targets** (`docs/PLATFORMS.md`). The four
  targets are `aarch64-linux-android`, `x86_64-linux-android`,
  `aarch64-apple-ios` and `aarch64-apple-ios-sim`.
  - **Build.** The workspace builds for each with `std`, and the
    `ironcrypto` facade without it. The ARMv8 backends build on the
    aarch64 ones, and the libraries pass clippy `-D warnings` there.
    `scripts/check.sh` checks all of this in a new "phones" step.
  - **Constant-time gate.** `scripts/check-ct.py` reads each target's
    compiled probes on their own: 68 on each aarch64 target and 247 on
    x86-64 Android, 0 failures; 898 probe/target checks over all nine
    targets. The excused branches are identical, probe by probe and rule
    by rule, to linux-gnu's for the same architecture, and no ceiling was
    raised. The iOS targets' Mach-O assembly is translated for the checker
    by `macho_to_elf`, which has seven tests.
  - **OS entropy** comes from `SecRandomCopyBytes` on iOS, and from
    `getrandom(2)` on Android through `syscall(2)`, so it works from API
    level 21. Android falls back to `/dev/urandom` only on ENOSYS or EPERM.
    Both used to read `/dev/urandom`, and macOS still does.
  - **Android has not executed anywhere.** No emulator or device was used.
    `scripts/android-test.sh` pushes the test binaries and `ic` to an
    emulator or phone over adb and runs them there, the power-on self-test
    included; it is written but not yet run.
  - **iOS has not executed anywhere.** There was no Mac here.
    `scripts/ios-sim-test.sh` runs the suite in an iOS simulator through
    `xcrun simctl spawn`, and is written but not yet run.

- **`ic-ec`: P-521's doubling and mixed addition on MULX/ADX.** The same
  generator writes them as one block each, and ECDH's multiplication and
  verification's chain run on them where the CPU has BMI2 and ADX. A
  doubling takes about 20 percent less time than the portable one, timed
  alternately in one process, and the mixed addition is at parity; ECDH,
  signing and verification are at parity end to end (six alternating
  `vg-ec` rounds against integrate-vg2 at 100 percent load: ECDH 251 us
  [197..280] against 233 [225..350], verify 282 [260..328] against 261
  [252..344]). Results are unchanged: tests hold the kernels to the
  portable field over every pairing of 300 operands, the blocks to the
  portable formulas, the multiplication and the chain to the portable
  ones; the `vg-ec` cross-check passes. Five new `ct_p521_adx_*` probes.

- **`ic-ec`: X448 and Ed448 verification run on MULX/ADX where the CPU
  has BMI2 and ADX.** `scripts/gen_adx_521_448.py` writes X448's ladder
  step and Ed448's doubling and addition each as one straight-line `asm!`
  block over a workspace of saturated 64-bit words, with a proof map per
  block (`scripts/adx_521_448_proof_map/`); it simulates every
  instruction, flags included, against the formulas modulo p before
  writing. One field operation at a time the saturated form is no faster
  than the portable field on a Zen 5 core (a square is slower); a whole
  formula as one block is. Against integrate-vg2, six alternating rounds
  of `vg-ec` on a shared Ryzen 9 9900X at 100 percent load: X448 agree
  108 us median [100..177] against 152 [143..177], verified-garbage's time
  over ours 1.13 against 0.82; Ed448 verify 182 us [158..236] against 216
  [184..284], 0.97 against 0.82; Ed448 signing unchanged. The portable
  paths remain for other CPUs and are what the existing probes read,
  unchanged. Results are unchanged: tests hold the kernels' products and
  squares to the portable field over every pairing of 300 operands, the
  blocks to the portable formulas, the ladders and chains to the portable
  ones, and an X448 step to the portable one from every combination of
  carry-provoking words; RFC 7748 (the million-iteration check included),
  RFC 8032 and the Wycheproof X448 vectors pass, and the `vg-ec`
  cross-check against verified-garbage passes byte for byte. Six new
  `ct_*_adx_*` probes; docs/CONSTANT_TIME.md has the section.

- **Faster ML-DSA signing on AVX2.** Signing's rounding and bound checks
  (`reduce32` before each inverse transform, `HighBits` of `w`, `z` and
  its check, `LowBits` of `w - c s2` and its check, the `c t0` check and
  `MakeHint`) are generated integer-domain assembly
  (`ic-mldsa/src/avx2_round.rs`, from `scripts/gen_mldsa_avx2.py`), eight
  straight-line blocks with proof maps and bounds that chain from the
  transforms' maps; IronProof has no result for them yet. The checks no
  longer branch per polynomial: an attempt's failures are gathered in a
  flags vector and read once. `w1` and `z` are packed a whole group of
  coefficients at a time, ExpandMask is decoded four bytes at a time, and
  with `std` the secret-key range check is made on the coefficients the
  signer decodes anyway. Signatures are unchanged byte for byte (ACVP,
  Wycheproof, and the verified-garbage harness's cross-check). Against
  integrate-vg2, seven alternating rounds on a shared Ryzen 9 9900X at
  95 to 100 percent load, signing medians are 42, 44 and 40 percent faster
  for ML-DSA-44, -65 and -87, the spreads apart for -44 and -87 and
  touching at one -65 outlier; ML-DSA-44 key generation, which signs once
  for its consistency test, is faster too, and the other key generation
  and verify rows are at parity. New `ct_mldsa_avx2_*` probes: `reduce`,
  `w1_32`, `w1_88`, `z`, `r0_32`, `r0_88`, `hint_32`, `hint_88`.

- **`ic-mlkem`: the AVX2 kernels are generated assembly with proof maps.**
  `scripts/gen_mlkem_avx2.py` writes the NTT, inverse NTT, base
  multiplication, compression (1, 4, 5, 10 and 11 bits), twelve-bit
  decoding, `cbd2`, `normalize`, `to_mont`, `add_assign` and `reduce` as
  sixteen straight-line `asm!` blocks of integer-domain AVX2
  (`ic-mlkem/src/avx2_kernels.rs`), with the scheduler, allocator and
  simulator of `gen_nist_ifma.py`, extended for 16-bit and 8-bit lanes
  without changing any existing generator's output. Each block's input and
  output bounds are proved, written per lane into its proof map
  (`scripts/mlkem_avx2_proof_map/`), and checked against every caller
  (docs/CONSTANT_TIME.md); IronProof has no result for these kernels yet.
  Results are unchanged, byte for byte: tests compare the assembly, the
  replaced intrinsics (kept as a test-only oracle) and the portable code at
  and inside every bound, the reductions at every 16-bit value and
  compression at every coefficient, and the ACVP and Wycheproof ML-KEM
  vectors pass through it. The eleven `ct_mlkem_avx2_*` probes compile to
  calls into the blocks, with no counter loop left to excuse (eight
  before). Speed is at parity: ML-KEM-768/1024 key generation,
  encapsulation and decapsulation against integrate-vg2, ten alternating
  rounds on a shared Ryzen 9 9900X at full load, are within the run-to-run
  spread (medians 13 percent faster to 22 percent slower, every range
  overlapping); in one process the kernels match the intrinsics, base
  multiplication after taking LLVM's three simplifications of it.

- **The CNSA 2.0 profile cites NSA advisory PP-26-4956 and chooses
  hybrids.** `ic_ontology::profile::CNSA_2_0` now follows the advisory's
  Tables I and II. Its source gives the advisory's URL and the digest of the
  copy that was read. `choose(AgreeKey)` is `mlkem1024-p384` and
  `choose(SignData)` is the new composite. ML-KEM-1024 and ML-DSA-87 remain
  members, never chosen alone. In an approved-only build the profile has no
  answer for those intents. ECDH and ECDSA on P-384 are members as the
  hybrids' halves. LMS is noted as recommended at SHA-256/192, and SHA3-384
  and SHA3-512 are excluded as hardware-only. The `mlkem1024-p384` entry
  gains a serious constraint: its combiner is SHA3-256, so prefer
  SecP384r1MLKEM1024 in TLS.

### Fixed

- **RSA-OAEP decryption accepted a ciphertext of 0, 1 or n - 1.** SP 800-56B
  Rev. 2, 7.1.2.1, defines RSADP only for 1 < c < n - 1; `ic_rsa` checked only
  c < n. A ciphertext outside the range is now refused before the private
  operation, with the error every other failure gives (`c` and `n` are
  public, so the comparison is not constant time and need not be). Found by
  Wycheproof's three SmallIntegerCiphertext cases in `rsa_oaep_misc_test.json`
  (tcIds 376, 385, 392), which it marks acceptable and which constructed
  labels make decrypt: they are now refused, and leaving the check out fails
  that test.

- **`ic-cipher`: the AES-NI kernels no longer leave copies of secrets on
  the stack.** Written with intrinsics, AES-256's fifteen round keys and
  eight blocks did not fit in sixteen registers, and the compiled kernels
  kept copies of round keys, and XTS's tweaks, OCB's offsets and OCB's
  plaintext, in their stack frames and left them there; IronProof found a
  copy of round key 0 in `ct_aes256_aesni_ctr8`'s frame. On x86-64 every
  AES-NI kernel (single and batched blocks, CBC, CBC-MAC, the three counter
  forms, XTS, OCB3) is now legacy-SSE inline assembly that reads each round
  key from the caller's `Keys`, which is wiped on drop, and touches no stack;
  the counter modes' zeroized tail buffer is the only stack they use. They
  need only SSE2 and AES-NI, and were run under QEMU on Westmere. `Keys`'
  wipe is one volatile store per round key. OCB refuses a block number that
  would wrap. AES-GCM's own AES-NI path and the key expansion are intrinsics
  still, and still store to the stack (`docs/CONSTANT_TIME.md`, "AES-NI
  kernels without stack copies"). 32-bit x86 is unchanged.

### Migration

- `ic_sig::composite::sign`: keep the returned length and use
  `&sig[..n]`; size the buffer with `signature_len()`.
- A `Policy` struct literal: add `..Policy::DEFAULT`, or `prefer:
  Preference::Cnsa2`.
- To keep 0.5.0's answers: `Policy::DEFAULT.compat()` (or
  `FIPS_APPROVED.compat()`, `POST_QUANTUM.compat()`), `ic recommend
  <intent> --compat`. Code that read `FIPS_APPROVED`'s answer for agree-key or
  sign-data now gets P-384 rather than P-256; check `quantum_safe()`, or ask
  with `.compat()` for P-256.
- TLS clients that must reach servers without a hybrid group or TLS 1.3:
  `ic_rustls::client_provider()`, and check `diagnostics::assess` after each
  handshake. Servers that must accept classical clients:
  `ic_rustls::compat_provider()`, or `hybrid_preferred_provider`, which still
  offers the hybrids first.
- Nothing to do for `ic_drbg::Rng` unless a test pinned its output for a
  fixed seed; seed `HmacDrbgSha256` directly for that.


## 0.5.0

0.5.0, not 0.4.1: it breaks compilation for code outside the workspace that
builds `ic_ontology::Policy` with a struct literal naming every field. Public
enums and the ontology also grew, and compatibility with 0.4.0 was not
machine-checked (cargo-semver-checks was not run, offline); the break below
was found in a spot check of the public items whose entries mention an API
change, so others are not ruled out.

### Breaking

- **`ic_ontology::Policy` gains a public field, `excluded`**, for algorithm
  agility (see `ic_fips::disable_assumption` under Added). `Policy` is not
  `#[non_exhaustive]`, so a struct literal that names the four old fields and
  no `..` fails with E0063, and a pattern that destructures it without `..`
  with E0027. Write `..Policy::DEFAULT` (or `excluded: Assumptions::EMPTY`) in the
  literal. Inside the workspace, `ic-cli`'s `recommend_json` built such a
  literal and now passes `excluded`. The public enums that gained variants,
  `ic_core::ErrorKind` (`AssumptionDisabled`) and `ic_ontology::Assumption`
  (`FfDiscreteLog`, and `Rc4`, `Rc2`, `Idea`, `Cast5` and `Seed` for the
  refusals), were already `#[non_exhaustive]`, and the methods
  `ic_core::traits::BlockCipher` gained each have a default.

### Changed

- **`ic-mldsa`: the AVX2 NTT, inverse NTT and pointwise products are
  generated assembly with proof maps.** `scripts/gen_mldsa_avx2.py` writes
  them (`ic-mldsa/src/avx2_kernels.rs`) as six straight-line `asm!` blocks
  of integer-domain AVX2, by the method of `gen_f51x4.py` and with
  `gen_nist_ifma.py`'s scheduler, allocator and simulator, extended for
  AVX2 without changing either older script's output. Every value is
  bounded by interval arithmetic and an overflow refused; the emitted
  instructions are simulated against the portable code's integers, bit for
  bit, and against the arithmetic modulo q. Results are unchanged, byte for
  byte: tests compare the assembly with the replaced intrinsics (kept as a
  test-only oracle) and the portable code at and inside every input bound
  and past them, and the ACVP and Wycheproof ML-DSA vectors pass through the
  assembly, the intrinsics and the portable code alike. A proof map per
  block (`scripts/mldsa_avx2_proof_map/`) is there for IronProof's
  functional targets; IronProof has no result for these kernels yet. The
  four `ct_mldsa_avx2_*` probes now compile to calls into the blocks, with
  no counter loop left to excuse (two, three, one and one before). Speed is
  at parity: the kernels timed in one process match the intrinsics, and
  ML-DSA-44/65/87 key generation, signing and verification against
  integrate-vg2, six alternating rounds on a shared Ryzen 9 9900X, are
  within the run-to-run spread (medians 1 percent faster to 5 percent
  slower).

- **Intel's MCDT mitigation around the operations that need it.**
  `ic_core::mcdt::Guard` saves MXCSR, loads `0x1FBF` and fences on entry, and
  fences and restores the saved value on drop, on every way out, unless the
  CPU enumerates `MCDT_NO` or MXCSR already holds `0x1FBF`. It is held by
  X25519 and Ed25519 on AVX-512 IFMA, every Ed25519 basepoint multiplication,
  the P-256/P-384 IFMA multiplications, RSA's IFMA exponentiations, Poly1305
  on AVX2, each Argon2 segment, every ML-KEM key generation, encapsulation and
  decapsulation, and ML-DSA key generation and signing: the code a survey of
  the compiled crates found running instructions on Intel's list on secrets
  (`docs/CONSTANT_TIME.md`, "MXCSR configuration dependent timing"). Not run
  on an affected Intel processor; no timing difference was measured.

- **Vector registers cleared after more kernels.** `ic_core::vregs::Wipe`
  zeroes `xmm0`..`xmm15` (`vzeroall` with AVX) when dropped, after the X25519
  IFMA ladder (whose proved kernels end with `vzeroupper` and kept limbs in
  the low halves), Ed25519's basepoint multiplication, RSA's public IFMA
  exponentiation, ChaCha20 on AVX2, ChaCha20-Poly1305's short path, Poly1305
  on AVX2 and its `finalize`, AES-NI's batch, CTR, CBC, CBC-MAC, XTS and
  OCB3 kernels, POLYVAL on `PCLMULQDQ`, AES key setup and AES-GCM's
  H-power table (whose own by-value moves still leave the key's bytes; see
  `docs/CONSTANT_TIME.md`), the X25519 public key through the
  Ed25519 basepoint table, Argon2,
  ML-KEM and ML-DSA; on AVX-512 CPUs it also zeroes `zmm16`..`zmm31` and
  `k1`..`k7`, which `vzeroall` does not reach and which an `x86-64-v4` build
  was seen to leave key bytes and coefficients in. Tests read the registers
  straight after each operation returns, in default and `x86-64-v4` builds. Per-block
  AES, SHA-2, HMAC and KMAC are not cleared (`docs/CONSTANT_TIME.md`, "Vector
  registers after the remaining kernels"). ML-KEM's AVX-512 rejection
  sampler reads only public data and takes neither a guard nor a clear of
  its own.

- **`ic-cipher`: AES modes on 512-bit VAES and `VPCLMULQDQ`.** Counter mode
  (SP 800-38A's counter and AES-GCM-SIV's), XTS each way, CBC decryption
  and POLYVAL run thirty-two blocks (POLYVAL sixteen) a loop iteration in
  assembly (`modes_x86_asm.rs`) where the CPU has AVX-512F/BW, VAES and
  `VPCLMULQDQ`, behind AES-GCM's 512-bit detection, so `--cfg ic_no_avx512`
  and `--cfg ic_no_vaes` turn them off too. Inputs shorter than a group (512
  bytes; 256 for POLYVAL) and the rest after the groups take the AES-NI
  kernels as before. AES-GCM-SIV's POLYVAL computes the powers of H above
  the first only for an input that uses them, so a short message no longer
  pays for them. Against integrate-vg2's tip, binaries run alternately on a
  loaded Ryzen 9 9900X (indicative, not controlled): at 1 MiB AES-128-CTR
  about 4.7x, AES-128-XTS 3.7-4.5x, AES-128-CBC decryption 3.6x,
  AES-128-GCM-SIV 3.5-4.2x, and CCM and AES-SIV, through their counter
  mode, about 1.1x; at 64 B AES-GCM-SIV about 1.1x and the rest at parity.
  Each kernel has a compiled-code probe (`ct_aes256_vaes512_*`,
  `ct_polyval_vpclmul512`), runs under its dispatcher's `Wipe`, and is
  exercised by a vector-residue test (`docs/CONSTANT_TIME.md`).

- **Faster ChaCha20-Poly1305 on AVX-512**, measured against
  pyca/verified-garbage with `bench/`'s `vg-chacha` rows on a loaded
  machine, so the figures are indicative, not controlled:
  - Poly1305 runs eight lanes of radix 2^44 on AVX-512 IFMA from 256 bytes
    up: about 2.8-2.9x faster alone from 16 KiB. It runs under the MCDT
    guard, with a register clear, as the AVX2 path does. It has no
    IronProof result.
  - ChaCha20's sixteen-block AVX-512 group keeps its transposes in
    registers, and takes per-lane counters. The AEAD computes its Poly1305
    key and a message's last blocks in one group. The group is one
    straight-line asm block, with the loop over groups in Rust. IronProof's
    result is for the earlier block; its re-proof is pending.
  - An empty Poly1305 `update` returns at once.
  - Sealing is about 1.5-1.7x faster from 1 KiB up, and about 2x at 256 B.

- **Faster X25519 key generation, ECDSA verification, P-521 and Ed448
  signing**, measured against pyca/verified-garbage with `bench/`'s `vg-ec`
  rows on a loaded machine, so the figures are indicative, not controlled:
  - X25519 public keys, under `std`, come from the Ed25519 basepoint table's
    constant-time scan mapped to `u = (1 + y) / (1 - y)` instead of the
    ladder: about 3.3x faster. `no_std` keeps the ladder, and the self-test
    now also runs RFC 7748's shared secret so the ladder stays covered.
  - P-256 and P-384 ECDSA verification run on the AVX-512 IFMA lane kernels
    where the CPU has them, keeping Q's multiples Jacobian; an exceptional
    case leaves Z = 0 and falls back to the exact chain. P-384 verify is
    clearly faster; P-256's gain is inside the noise. P-384's IFMA addition
    kernels, which verification now uses as ECDH and signing already did,
    have no IronProof result.
  - P-521's field reduces by its Mersenne prime instead of generic
    Montgomery arithmetic, both P-521 rings invert by Bernstein-Yang
    divsteps (1550, above the 1506 their Theorem 11.2 requires at 521
    bits), and the generator table has 32 entries a window, scanned in
    constant time: key generation and signing about 2.2-2.7x faster, ECDH
    and verification about 1.8-2x.
  - Ed448 reduces scalars mod L by three folds at 2^446 and one masked
    subtraction instead of bit by bit: signing about 1.5x faster.

- **Arm data-independent timing is held around the ARMv8 kernels.**
  `ic_core::dit::Guard` sets `PSTATE.DIT` on a core that implements FEAT_DIT
  around each AES, PMULL GHASH and SHA-2 kernel call, and on drop clears it
  only if it set it. On a core without FEAT_DIT nothing touches the register.
  Run under qemu-aarch64, not on ARM hardware; `docs/CONSTANT_TIME.md` records
  what the mode does not establish. It makes nothing constant time by itself.

- **Post-quantum answers are at category 5**, after the quantum module-lattice
  result of 2026-11-30 ("Galactic Quasi-Polynomial Quantum Algorithms for
  Integral and Module Lattices") and the CIRG statement on it, which
  recommends the highest security level each application can support. The
  paper's general Module-LWE theorem names no threshold; its formalization
  proves its statements on ML-KEM- and ML-DSA-like keys from ring degree 2^29
  (key recovery) or 2^30 (message recovery, ML-DSA `s1`), where the paper says
  "for all sufficiently large n". Its authors state the algorithms are not
  practical for ML-KEM's or ML-DSA's parameter sets, whose degree is 256;
  nothing implemented here is broken. The findings cite formal-math commit
  487d559 and CIRG's statement with an archived copy. Signing under
  `--post-quantum` gets the ML-DSA-87 + Ed448 composite; under
  `--fips --post-quantum`, ML-KEM-1024 with ECDH P-384 and ML-DSA-87 with
  ECDSA P-384. Key agreement under `--post-quantum` is MLKEM1024-P384, the category 5 hybrid, with
  X-Wing, whose lattice half is ML-KEM-768 and which is smaller, as the
  alternative; under `--fips --post-quantum`, which neither hybrid meets,
  ML-KEM-1024 with the rule to pair it with ECDH P-384.
- **The lower parameter sets carry `prefer-the-highest-security-level`**
  (serious): ML-KEM-512 and -768, X-Wing, ML-DSA-44 and -65, and the
  ML-DSA-44 and -65 composites.

- **`ic recommend --post-quantum` no longer names a lattice scheme alone.**
  Key agreement gets X-Wing and signing gets the ML-DSA-87 + Ed448
  composite, with SLH-DSA as the alternative that rests on no lattice; ML-KEM
  and ML-DSA alone are listed as rejected, with the reason. Under a FIPS
  policy, where neither hybrid is approved, the pure scheme is still named,
  with the rule to pair it with ECDH or ECDSA. Lattice cryptanalysis is young,
  and a hybrid keeps the classical half's security if it breaks.
- **`deploy-post-quantum-in-a-hybrid` is critical**, not serious, on every
  ML-KEM and ML-DSA entry, and a new rule, `no-lattice-alone` ("Never deploy
  ML-KEM or ML-DSA alone."), is in `ic_ontology::RULES`, `ic rules`, the MCP
  greeting and `AGENTS.md`.
- **`ic-hash`: BLAKE3 hashes up to eight chunks, and eight parent nodes, at
  once on x86-64 with AVX2**, about 6.2x faster than one chunk at a time at
  1 MiB (4.2 GB/s against 0.7 on a Ryzen 9 9900X), 5.2x at 64 KiB, 3.6x at
  16 KiB and 1.5x at 4 KiB; inputs of a chunk or less are unchanged. Whole chunks that
  are not the last go through one block of assembly, generated by
  `scripts/gen_blake3_x86.py`, that holds eight states in the sixteen `ymm`
  registers, one chunk per 32-bit lane. Every instruction it uses is an
  integer-domain form on Intel's data-operand-independent timing list, it
  zeroes its registers and overwrites its working memory before it ends, and
  `scripts/check-ct.py` reads it as the probe `ct_blake3_hash8`. A second
  block from the same template, `ct_blake3_parents8`, compresses eight parent
  nodes, so that aligned runs of up to 64 chunks are reduced to one chaining
  value as a whole subtree. Fewer than eight trailing chunks are copied into
  a zeroed buffer, which is wiped. Large inputs run at about five sixths of
  the `blake3` crate's AVX2 speed. Outputs are unchanged, against the BLAKE3
  team's vectors in all three modes.
- **`ic-hash`: BLAKE3 is faster on short inputs**, by about 30% at 32 bytes,
  15% at 300 and 10% at 1 KiB (an in-process A/B against the previous code;
  large inputs are unchanged). A compression reads the block through a
  precomputed message schedule instead of permuting a copy of it six times,
  a compression that only yields a chaining value writes it in place instead
  of returning sixteen words to cut down and wipe, and `Drop` wipes the
  chaining-value stack up to the deepest it has been rather than all 54
  entries. Every wipe of data that still exists is kept; the copies that
  needed wiping are gone. Outputs are unchanged, against the BLAKE3 team's
  vectors in all three modes.
- **`ic-hash`: BLAKE2s and BLAKE2b are faster**, BLAKE2s about 2x and
  BLAKE2b about 1.4x on 4 MiB, and 1.3-1.4x on 64-byte messages (an
  interleaved A/B on a Ryzen 9 9900X at full load from other jobs). The
  rounds are written out with SIGMA's message indices as constants; looped
  through the table, the compiler had loaded and bounds-checked each index
  and kept the state on the stack. Outputs are unchanged, against RFC 7693's
  vectors and self-tests.
- **`ic-kdf`: Argon2 with more than one lane starts its threads once a
  run**, and they meet at a barrier after each slice, where every slice had
  started its own; the threads also fold in the final block and wipe their
  own lanes. On a loaded machine, where starting a thread took about 10 ms,
  64 MiB, t=3, p=4 went from 1.4-1.9 s to 0.2-0.4 s. Each segment sits
  behind its own lock, which no thread ever waits on; nothing new is
  unsafe. Outputs are unchanged, against RFC 9106's and libargon2's vectors.
- **`ic-kdf`: PBKDF2-HMAC-SHA256 is about 1.3x faster on SHA-NI** (600 000
  iterations: 51-52 ms from 62-76, a loaded Ryzen 9 9900X). Each iteration
  runs the HMAC's end from the two keyed chaining values on a block built
  once, instead of cloning both keyed states, buffering, padding and wiping
  the clones. Outputs are unchanged, against Wycheproof's PBKDF2 cases and a
  new property test against RFC 8018 transcribed from HMAC.

### Fixed

- **`ic_mldsa` signed under semi-expanded private keys whose `s1` or `s2`
  was out of range.** An encoding above `2 * eta` decodes to a coefficient
  outside [-eta, eta], which no key generation produces; `sign` and
  `sign_mu` signed under such keys, and the signatures verified. Wycheproof's
  six `InvalidPrivateKey` cases found it. Signing now checks every
  coefficient first, without branching on any of them, and returns `false`.
  Only direct callers of `ic_mldsa` could reach it: `ic_sig`'s signer refuses
  an ML-DSA key without its seed.

### Added

- **HMAC-SHA-224 and HMAC-SHA-512/224, and PBKDF2 over four more PRFs.**
  `ic_mac::HmacSha224` (`hmac-sha2-224`) and `ic_mac::HmacSha512_224`
  (`hmac-sha2-512-224`) beside the SHA-256, -384, -512, -512/256 and SHA-3
  instantiations that were already there; and `pbkdf2-hmac-sha2-224`,
  `-384`, `-512-224` and `-512-256`, which need no new code, `pbkdf2` being
  generic over its PRF, only ontology entries, self-tests and vectors. The
  password-storage floors are unchanged and apply to all of them: at least
  1000 iterations and a 16-byte salt, enforced in `pbkdf2` itself, and
  600 000 iterations for password hashing, enforced by `ic lint`. Six more
  self-tests (`TEST_COUNT` 129, 85 in an approved-only build). Checked
  against RFC 4231 (SHA-224, cases 1, 2 and 6) and Project Wycheproof's
  `hmac_sha224`, `hmac_sha512_224`, `hmac_sha512_256`, `pbkdf2_hmacsha224`
  and `pbkdf2_hmacsha384` files, every case; Wycheproof has no PBKDF2 file
  for SHA-512/224 or SHA-512/256, so those two are held to RFC 8018
  section 5.2 transcribed from HMAC's one-shot tags, and their self-test
  values are OpenSSL's. Provenance in `docs/FIPS.md`. RC4, RC2, IDEA, CAST5
  and SEED already resolve to refusals (8856401); nothing was added there.

- **ML-DSA external mu.** `sign_mu`, `verify_mu`, `mu` and `MU_LEN` for
  ML-DSA-44, -65 and -87: FIPS 204 section 6.2's split, where whoever holds
  the message computes `mu` and the module holding the key signs it. The
  framed signers and `sign_mu` share one core. Checked against NIST ACVP's
  internal/external-mu cases (180 signatures, 90 verifications) and every
  Wycheproof mu value. Like every other ML-DSA entry point, all three refuse
  in the error state.

- **AES-192 for CCM, SIV and OCB3**: `Aes192Ccm` (approved), `AesSiv384` and
  `Aes192Ocb3` (not approved), each with a CAST from its source (CAVP VNT192,
  Wycheproof SIV tcId 155, RFC 7253's iterated check). TEST_COUNT 123,
  approved-only 79.

- **Broader conformance tests, read from the files as published.** NIST
  CAVP AES ECB/CBC (KAT, MMT and Monte Carlo), GCM, CCM, CMAC and RSA
  SigVer (PKCS#1 v1.5 and PSS); Wycheproof ML-DSA verify and sign, seeded and
  semi-expanded. Every file is byte-exact under `testvectors/sources/`, its
  SHA-256 checked by the tests, its provenance in `docs/FIPS.md`.

- **Refusals for legacy algorithms**: RC4, RC2, IDEA, CAST5, SEED, DSA and
  P-192 (ECDSA and ECDH) are in the ontology as excluded, with reasons, so
  `ic ontology show rc4` answers with a refusal rather than nothing.

- **`bench/` compares against pyca/verified-garbage** (pinned commit), after
  checking that both libraries produce identical output for each row.

- **XMSS and XMSS^MT signature verification, in a new crate `ic-xmss`.**
  `ic_xmss::verify` and `ic_xmss::verify_mt` check RFC 8391 signatures under
  every parameter set NIST SP 800-208 approves: SHA-256, SHA-256/192,
  SHAKE256/256 and SHAKE256/192, twelve XMSS and thirty-two XMSS^MT sets, with
  SP 800-208's type codes and its four-byte prefix for the 192-bit hashes.
  RFC 8391's SHA-512, SHAKE128 and SHAKE256/512 sets are refused as
  unsupported, since SP 800-208 does not approve them. Verification only:
  stateful signing needs state management that belongs in a hardware module.
  No allocation, no panic on any input, variable time on public data. CNSA 2.0
  names XMSS beside LMS for firmware signing, and NSA's 2026-12-02 advisory
  asks that firmware signatures be prioritized. The ontology entry `xmss` is
  now available (approved, 192-bit floor as for HSS/LMS), the CNSA 2.0
  profile and the SI-7(15) control say so, and RFC 8391 is in the standards
  knowledgebase. Vectors (`crates/ic-xmss/tests/data/xmss.rsp`, from
  `scripts/gen_xmss_vectors.py`): RFC 9802's two certificate examples,
  liboqs's known-answer files for all twelve XMSS sets and the eight XMSS^MT
  SHA-256 sets, and xmss-reference's `test/vectors.c` outputs for XMSS^MT over
  the other three hashes, rebuilt in full by an independent transcription
  that must reproduce their published digests; NIST ACVP has no XMSS.
  One CAST, RFC 9802 appendix B (TEST_COUNT 120, approved-only 78). Not done:
  no `ic_sig` dispatch or X.509 reading of RFC 9802's identifiers.

- **Hybrid-only TLS 1.3 with rustls.** Use
  `ic_rustls::post_quantum_provider::<ic_mlkem::MlKem1024>()` to require
  SecP384r1MLKEM1024 as specified by RFC 10024. The provider offers TLS 1.3
  suites and a single hybrid group. Peers need a shared group to connect.

- **X25519MLKEM768 and SecP256r1MLKEM768 in `ic-rustls`**, RFC 10024's other
  two hybrid groups (codepoints 0x11EC and 0x11EB), for peers that implement
  only those. Opt-in through `ic_rustls::hybrid_provider` (hybrid groups
  only, TLS 1.3) and `ic_rustls::hybrid_preferred_provider` (hybrid groups,
  then the classical ones); both list SecP384r1MLKEM1024 first, so category 3
  never displaces category 5 in what this crate offers. The ML-KEM-768 half
  comes from the application through the new `ic_core::traits::MlKem768`,
  which `ic_mlkem::MlKem768` implements. X25519MLKEM768 puts ML-KEM first in
  both shares and in the secret, the NIST-curve groups put the curve first;
  RFC 10024 has no test vectors, so unit tests check each group's order
  against the RFC's text with test-double KEMs, and swapping either order
  fails them. Handshake tests run each group, client and server both
  `ic-rustls`, with the real ML-KEM. Pure MLKEM768 and MLKEM1024 groups are
  deliberately not offered: `no-lattice-alone`.

- **`ic-rustls` interoperates with OpenSSL 3.5.9 on all three RFC 10024
  groups**, the independent check the self-handshake tests cannot be. The new
  `tests/openssl_interop.rs`, ignored by default, finds OpenSSL 3.5 or later
  through `IC_OPENSSL` or `PATH` and runs each group both ways: this crate's
  client against `openssl s_server`, and `openssl s_client` against its
  server, on loopback, with certificates OpenSSL issues at run time. Both
  sides must report the group, OpenSSL's trace must show RFC 10024's share
  sizes, and data must cross both ways. It also has an OpenSSL P-521 server
  sign with `ecdsa_secp521r1_sha512` to this crate's client, and `s_client`
  resume from a `Ticketer` ticket over SecP384r1MLKEM1024 ("Reused").
  Putting X25519MLKEM768's curve first fails it in both directions, where
  the self-handshake tests still pass. Run it with
  `cargo test -p ic-rustls --test openssl_interop -- --ignored`.

- **ECDSA P-521 with SHA-512 in `ic-rustls`**, signed and verified
  (`ecdsa_secp521r1_sha512`, 0x0603), in TLS 1.3 and in the TLS 1.2 ECDSA
  suites. Only the matched pairing, as for P-256 and P-384. RSA stays at 2048
  to 4096 bits, the range `ic_rsa` takes; RSA-8192 certificates are refused.

- **A session ticketer in `ic-rustls`**, `ic_rustls::ticketer::Ticketer`, for
  `ServerConfig::ticketer`. AES-256-GCM under keys drawn from
  `ic_drbg::Rng::from_os()` and held in `Zeroizing`; nonces from
  `ic_cipher::Sealer`, so none repeats under a key; the key's random name
  leads each ticket and is its additional data. Keys rotate on a fixed
  schedule (six hours by default, at most 84); the previous key opens tickets
  for one more period, so no ticket is accepted more than twice the lifetime
  after it was issued. Resumption is tested over TLS 1.3 and TLS 1.2.

- **2026-11-30 and 2026-12-02 federal advisories in the ontology and security
  policy.** Recorded the 2026-12-02 NSA press release (Article 4662430) and
  the ONCD/NSA/CISA joint statement (Article 4662453), quoting only what they
  say, in `Assumption::findings()` on `rsa`,
  `ec-discrete-log`, `ff-discrete-log`, `module-lwe`, and `module-sis`, and in
  `CNSA_2_0`'s provenance; documented those two advisories alongside CISA's
  2026-11-30 *Defending Against Malicious Use of Agentic Offensive Frameworks*
  alert in `SECURITY.md` with the boundary between IronCrypto and the rest of
  the IronSecurity stack. Updated `scripts/advisories.sh` review date to
  2026-12-02 (0 RustSec vulnerabilities in compiled crates) and cleared git
  hook variables around `cargo audit`.

- **Algorithm agility: `ic_fips::disable_assumption`.** Stops using everything
  that rests on one hardness assumption, at run time, without a rebuild. From
  then on `check` and `guarded` refuse those algorithms with the new
  `ErrorKind::AssumptionDisabled`, hybrids included, since a hybrid would
  otherwise fall back to its classical half unnoticed. The switch is one-way
  for the life of the process. `disabled_assumptions` reads it and
  `policy_with_disabled` carries it into `recommend`. `Policy` gains
  `excluded` and `Policy::without`; `recommend` never names a candidate that
  rests on an excluded assumption and lists it in `rejected` with the
  assumption named. `ic recommend --without <assumption>` (repeatable) and a
  `without` array on the MCP `crypto_recommend` tool expose it.

- **X448** (`ic_ec::X448`), RFC 7748 section 5's Montgomery ladder on the
  Curve448 field that Ed448 already uses, with constant-time swaps, the
  scalar clamped as the RFC says and an all-zero shared secret refused, as
  X25519's is. Tested against RFC 7748 section 5.2's two vectors and its
  iterated test at 1 and 1,000 iterations (1,000,000 behind `#[ignore]`),
  section 6.2's exchange, and all 510 cases of Wycheproof's `x448_test.json`.
  Ontology entry `x448` (224-bit classical, not approved here, as X25519).
  Not a new default: no recommendation changed. A CAST is registered.

- **Argon2d and Argon2i in the ontology.** The two variants were implemented
  and tested against RFC 9106 sections 5.1 and 5.2 but had no entries. Each
  has one now, with a serious constraint quoting RFC 9106: Argon2d's data-
  dependent memory access leaks through timing, so use it only where
  side channels are out of scope; Argon2i's one- and two-pass trade-off
  attack is a factor of 5, against Argon2id's 2.1 and 1.33. `recommend
  hash-password` still answers Argon2id. A CAST each.


- **RSA-OAEP** (`ic_rsa::{OaepSha256, OaepSha384, OaepSha512}`, RFC 8017
  section 7.1), for key transport, with a label and MGF1 over the same hash.
  The decryption checks `Y == 0`, the label hash and the padding on every call
  without a branch or an early exit, moves the message with a fixed sequence of
  conditional moves, and returns one error for every failure, so there is no
  Manger oracle; a failure leaves the output zero. SHA-1 is not offered. Tested
  against all 247 cases of Project Wycheproof's seven RSA-OAEP files
  (116 valid, 131 invalid), stored in `crates/ic-rsa/tests/data/`; RFC 8017 has
  no OAEP vectors. Ontology entries `rsa-oaep-sha256`, `-sha384` and
  `-sha512` (class KEM, approved for key transport by SP 800-56B Rev. 2, with
  the constraint `oaep-decryption-error-indistinguishable`), CASTs from
  Wycheproof cases, and `SP 800-56B` and `rfc-8017-oaep-single-error` in the
  standards. Breaking the separator check and dropping the label-hash
  comparison each fail the tests.
- **Finite-field Diffie-Hellman over the five RFC 7919 groups**
  (`ic_rsa::{Ffdhe2048, Ffdhe3072, Ffdhe4096, Ffdhe6144, Ffdhe8192}`,
  `KeyAgreement`). The exponentiation is the constant-time fixed window RSA
  signs with, and for 6144 and 8192 bits, which the assembly backends do not
  take, the same algorithm over the portable Montgomery code. A peer key is
  accepted only if 2 <= y <= p - 2 and y^q = 1 (SP 800-56A Rev. 3
  5.6.2.3.1); a shared secret of 1 is refused. Each prime is re-derived in a
  test from RFC 7919's formula. ffdhe2048 is tested against NIST's ACVP sample
  vectors; **the other four groups have no known-answer test anywhere**, and
  their CASTs are pairwise-consistency tests. Ontology entries `ffdhe2048` to
  `ffdhe8192` (approved, SP 800-56A Rev. 3 appendix D; strengths 103 to 192 as
  RFC 7919 gives them), `RFC 7919` in the standards, and the new assumption
  `ff-discrete-log`. Five CASTs (bringing the total with RSA-OAEP and the
  other additions here to `TEST_COUNT` 119, 77 in an approved-only build).
  Dropping the `y^q = 1` check fails a test.
- **Findings on assumptions.** `Assumption::findings` (and `findings` in
  `ic ontology assumptions --json`) records published results on a hardness
  assumption, dated and sourced, with whether each reaches a parameter set
  implemented here. Module-LWE and Module-SIS carry the result of 2026-11-30.

- **MLKEM1024-P384** (`ic_hpke::mlkem1024_p384`),
  draft-irtf-cfrg-concrete-hybrid-kems-04 section 4.3 with the CG framework of
  draft-irtf-cfrg-hybrid-kems-12: ML-KEM-1024 and ECDH on P-384 under a
  SHA3-256 combiner, the category 5 hybrid. Checked against the draft's ten
  test vectors, every byte; their randomness is one repeated byte, so the
  order in which it is split is checked separately, against the rule. A
  self-test in `ic-fips`; an ontology entry; not approved-mode.
- **X-Wing** (`ic_hpke::xwing`), draft-connolly-cfrg-xwing-kem-11: ML-KEM-768
  and X25519 under a SHA3-256 combiner. Checked against the draft's three test
  vectors, every byte; a self-test in `ic-fips`; an ontology entry. A
  small-order X25519 half is refused rather than hashed, the one difference
  from the draft. Not approved-mode, since X25519 is not.
- **AES-CCM, AES-SIV, AES-OCB3 and AES-XTS** (`ic_cipher::{Aes128Ccm,
  Aes256Ccm, AesSiv256, AesSiv512, Aes128Ocb3, Aes256Ocb3, Aes128Xts,
  Aes256Xts}`; ontology `aes-{128,256}-ccm`, `aes-siv-{256,512}`,
  `aes-{128,256}-ocb3`, `aes-{128,256}-xts`). Eight self-tests in `ic-fips`
  (four of them included under `ic_approved_only`).
  - CCM, SP 800-38C and RFC 3610: nonces of 7 to 13 bytes and even tags of 4 to
    16, taken from the lengths of the slices passed in, and nothing else. All
    four SP 800-38C appendix C examples (C.4 has a 65 536-byte AAD, so the long
    length encoding), all 24 RFC 3610 packet vectors, and Wycheproof's
    `aes_ccm_test.json`. Approved.
  - SIV, RFC 5297: 256- and 512-bit keys (AES-128 and AES-256 under CMAC and CTR),
    an `Aead` over `[aad, nonce]` and `seal_ads`/`open_ads` over RFC 5297's
    vector of up to 126 strings. RFC 5297 A.1 and A.2, the intermediate values
    it prints, SP 800-38B's CMAC vectors, and Wycheproof's SIV-CMAC file. The
    384-bit key is not provided. Not approved.
  - OCB3, RFC 7253: nonces of 1 to 15 bytes, tags of 16, 12 and 8. All sixteen
    appendix A samples, the 96-bit-tag sample, the internal values it prints for
    `Stretch` and `Offset_0`, and the iterated check for all nine key and tag
    sizes. Not approved.
  - XTS, SP 800-38E and IEEE 1619-2018: AES-128 and AES-256, data units of 16
    bytes to 16 MiB with ciphertext stealing, and a key whose halves are equal is
    refused. IEEE 1619 annex B, its ciphertext-stealing
    cases, every record of NIST CAVP XTSGenAES (1400 used, 600 skipped for lengths that are not whole bytes) and Wycheproof's `aes_xts_test.json`. Unauthenticated,
    for storage only, and registered with the same `requires-separate-mac`
    constraint as AES-CBC and AES-CTR plus a critical `storage-encryption-only`.
    Approved.
  - `ic recommend encrypt-message` answers as before. `ic seal` and `ic open`
    take the CCM, SIV and OCB3 ids.

- **secp256k1 and the Brainpool r1 curves**: ECDSA and ECDH on secp256k1
  (`ic_ec::secp256k1`, SEC 2 v2.0 section 2.4.1) and on brainpoolP256r1,
  brainpoolP384r1 and brainpoolP512r1 (`ic_ec::brainpool`, RFC 5639 sections
  3.4, 3.6 and 3.7; the twisted t1 curves are not offered), each with the SHA-2
  hash of its size. They run the NIST curves' generic code
  (Montgomery field, windowed constant-time scalar multiplication, RFC 6979
  nonces, SEC1 decoding with the on-curve check, prepared peer keys); the one
  change to it is the doubling, which now takes `a = 0` and a general `a` as
  well as `a = -3` (`ACoefficient`). They have no assembly, so they are slower
  than P-256 and P-384. Checked against C2SP Wycheproof's ECDH and ECDSA sets
  for every one (ASN.1 and P1363 signatures), every case run and accounted
  for, against RFC 7027 Appendix A, and against 24 signatures from an
  independent RFC 6979 implementation. Eight self-tests in `ic-fips`, eight
  ontology entries, SEC 2, RFC 5639 and RFC 7027 in the standards
  knowledgebase, and `ic verify` takes the four signature schemes. SP 800-186
  Appendix H allows both groups of curves, for interoperability and for
  blockchain applications; the ontology marks all of them `not-approved`, so
  approved mode refuses them and `--cfg ic_approved_only` leaves them out.
  `recommend` does not change.

## 0.4.0

0.4.0, not 0.3.3: it breaks compilation for code outside the workspace that
matches the `ic-pkix` key enums exhaustively.

### Breaking

- **`ic_pkix::PrivateKeyInfo`, `PublicKeyInfo` and `KeyAlgorithm` gain an
  `Ed448` variant and are now `#[non_exhaustive]`.** A `match` on any of them
  outside `ic-pkix` needs a wildcard arm. Ed448 alone would have broken such a
  match; marking the enums non-exhaustive means the next added algorithm will
  not. Found by AirCom's build: IronSocketLayer 0.7.2 matches
  `PrivateKeyInfo` exhaustively in `SigningKey::from_pkcs8_der` and fails with
  E0004 against this release, so it needs a release of its own with the new
  arm. Inside the workspace, `ic-cli`'s map from key algorithm to ontology
  entry took the wildcard.

### Fixed

- **`ic-fips`:** the ML-DSA-87 known-answer test's doc comment sat on the
  composite ML-DSA-44 + Ed25519 self-test after the composites were added
  between them; it is back on `ml_dsa_87_self_test`.

### Added

- **Ed448** (`ic_ec::Ed448`, ontology `ed448`): RFC 8032 pure Ed448 on
  edwards448 with SHAKE256, through `SignatureScheme` with the empty context,
  and `Ed448Key::sign_with_context` / `Ed448VerifyKey::verify_with_context`
  for a context of up to 255 bytes. Portable and constant time: a field of
  eight 56-bit limbs, the RFC's complete projective formulas, fixed four-bit
  windows read by constant-time selection. Verification is strict as
  Ed25519's is. All nine RFC 8032 §7.4 vectors pass. Verification uses a
  single chain of doublings for `[S]B` and `[k]A`, with width-5 NAF
  recoding. It runs in variable time, since every input is public. Field
  squaring has its own routine, which needs 36 limb products where a
  multiplication takes 64. Measured A/B in `bench` (`ed448` mode): verify
  531 to 236 us, sign 317 to 271 us. Under `std`, signing reads a
  precomputed basepoint table, 57 windows of `1..=8` times `16^(2j) B` read
  by constant-time selection: 114 additions and 4 doublings per `[r]B`.
  That took signing from 245-262 us to 99-118 us over three alternated
  runs on a loaded host, for 57 KiB of statics built once, in 1 to 2 ms, on
  first use or by `ic_ec::prepare`. Ed448ph is not implemented. Not approved-mode, as
  Ed25519 is not. A new CAST, so `TEST_COUNT` is 87 (65 approved-only). The
  classical half of the composite `id-MLDSA87-Ed448-SHAKE256`, to follow.
- **P-256's x86-64 field arithmetic as probes on their own**
  (`ct_p256_fp_add_words`, `ct_p256_fp_sub_words`,
  `ct_p256_fp_mul_plain_words`, `ct_p256_fp_square_plain_words`): the
  addition and subtraction `p256_field` dispatches to, and the
  multiplication and squaring it runs where the CPU lacks BMI2 or ADX, on
  words, without the conversions the byte-level probes add. For IronProof's
  functional targets.
- **Ed448 in the compiled-code gate** (`scripts/check-ct.py`), on x86-64
  and aarch64: eleven probes covering the field, the table read and
  recoding, the point formulas, the windowed multiplication, and the scalar
  arithmetic modulo L. To pass, the point formulas now update in place
  (a 192-byte point copied whole is a `memcpy` call), the reduction modulo L
  and `mul_add` no longer branch on an index, and two loop bodies are out of
  line so their counters stay in registers. The gate's loop rule now accepts
  a direct call to a function in the same file when the counter is in a
  register the call preserves. Not covered on the 32-bit targets, where the
  128-bit field arithmetic compiles to multi-word loops and runtime-library
  copies (`docs/CONSTANT_TIME.md`, "Ed448 on the 64-bit targets"). Signing
  and verification measured at parity against the previous revision, five
  alternated rounds each.
- **Ed448 keys and signatures through `ic_pkix` and `ic_sig`**:
  `SignatureAlgorithm::Ed448`, `KeyAlgorithm::Ed448`, `PublicKeyInfo::Ed448`
  and `PrivateKeyInfo::Ed448` (id-Ed448, 1.3.101.113, RFC 8410), `ic_sig`'s
  `PublicKey::Ed448` and verification, and `SoftwareSigner` reading an Ed448
  PKCS#8 key. Keys and signatures agree with OpenSSL 3.5.9 byte for byte
  (`testvectors/openssl-ed448.json`). The new variants break a caller that
  matches these enums exhaustively, which is why this release is 0.4.0 (see
  Breaking). Certificate issuance under Ed448 is not added.
- **Composite ML-DSA signatures** (`ic_sig::composite`, ontology
  `mldsa44-ed25519-sha512`, `mldsa65-ed25519-sha512`,
  `mldsa87-ed448-shake256`): id-MLDSA44-Ed25519-SHA512,
  id-MLDSA65-Ed25519-SHA512 and id-MLDSA87-Ed448-SHAKE256 from
  draft-ietf-lamps-pq-composite-sigs-19. ML-DSA and EdDSA both sign one
  pre-hashed, labelled message, with a context of up to 255 bytes, and a
  signature verifies only if both halves do. Keys are the draft's
  concatenated seeds and public keys. The public keys derived from Appendix
  E's private keys match, and Appendix E's signatures verify with and without
  its context. ML-DSA signing is hedged, so the signatures made here differ
  from the draft's. This is an Internet-Draft, and its labels and object
  identifiers may change before it becomes an RFC. Not approved-mode, and
  compiled out with `ic_approved_only`. Three new CASTs, so `TEST_COUNT` is
  90 (still 65 approved-only).
- **Composites through `ic_sig`**: `SignatureAlgorithm::MlDsa44Ed25519Sha512`,
  `MlDsa65Ed25519Sha512` and `MlDsa87Ed448Shake256`, `PublicKey::Composite`
  from a SubjectPublicKeyInfo, verification through `ic_sig::verify`, and
  `SoftwareSigner` reading the draft's PKCS#8 key. All of these use the empty
  context, as the draft's certificates do. The SubjectPublicKeyInfo of each
  Appendix E certificate is read, and its self-signature verifies. The
  draft's PKCS#8 keys sign, and report the certificate's SubjectPublicKeyInfo
  byte for byte. An approved-only build still reads composite keys, but
  refuses to verify or sign with them, as it does for Ed25519.
  `PublicKey` and `SignatureAlgorithm` are `non_exhaustive`.
- **Hardness assumptions in the ontology** (`ic_ontology::assumptions`):
  which problem each algorithm's security rests on (`module-lwe`,
  `module-sis`, `ec-discrete-log`, `rsa`, `aes`, `chacha`, `sha-2`, `keccak`,
  and the rest), and `affected_by` for the reverse question, what a break of
  one would touch. Primitives declare theirs; composites inherit through their
  `built-on` and `specializes` edges, so HPKE, PBES2, the DRBGs and the KDFs
  follow from what the registry already says they are built on. Poly1305 and
  Shamir's scheme are listed as unconditional. A test fails if any entry rests
  on nothing. `ic ontology assumptions [<id>]`, the `crypto_assumptions` MCP
  tool, and a `restsOn` field on `ic ontology show --json`. Additive: `Entry`
  is unchanged.
- **Encrypted PKCS#8** (`ic_pkix::pbes2`, ontology `pkcs8-pbes2`):
  `EncryptedPrivateKeyInfo` under PBES2 with PBKDF2-HMAC-SHA-256 and
  AES-256-CBC, read and written, PEM label `ENCRYPTED PRIVATE KEY`.
  `PrivateKeyInfo::to_encrypted_der` and `from_encrypted_der`, and `encrypt`
  and `decrypt` on DER. Both sides refuse fewer than 600 000 iterations or more
  than 10 000 000, and any PRF or cipher but those two. Writing matches
  OpenSSL 3.5's output byte for byte for the same salt and IV, and keys OpenSSL
  encrypted decrypt (`testvectors/openssl-pkcs8-pbes2.json`). CBC because the
  format admits no AEAD and OpenSSL refuses one; the format is not
  authenticated, which the entry's constraints say. A new CAST, so
  `TEST_COUNT` is 86 (65 approved-only). ic-pkix now depends on ic-kdf,
  ic-cipher and ic-mac, and performs cryptography in this one module.
- **P-384 portable Montgomery multiplication is proved, in pieces**
  (`docs/PROOFS.md`, "P-384 multiplication"). `arith::wide::mont_mul`, which
  `Fp` and `Fn` `mul` and `square` run off x86-64, now has Kani proofs of the
  carries of its two phases over arbitrary 64-by-64 products, of the quotient
  digit's low-word lemma for both rings, and of the closing subtraction for
  both rings; Z3 and cvc5 check the polynomial identity of its seventy-two
  products, the telescoping of its six rows, the bound `T < 2m` and the
  congruence (`crates/ic-ec/proofs/smt/mont-*.smt2`, generated by
  `scripts/gen_mont_smt.py`). Four steps join the pieces and are argued, not
  machine-checked; they are listed. The x86-64 assembly is still tested, not
  proved. Every new proof was checked to fail on a mutated implementation.
- P-256: a harness proving the one fact the schoolbook proofs assume of a word
  product, that it is at most `(2^64 - 1)^2`.
- Kani proofs now number 71.

### Changed

- `arith::wide::mont_mul` is written with `word_mul` and `quotient_digit`
  helpers, `close`, and two macros for the phases of its loop, so that the
  proofs can take them apart. `scripts/check-ct.py` passes on x86-64 (131
  probes, 0 failures).
- Documentation only: a single-state AVX-512 Keccak-f[1600] was built twice and
  measured against the scalar permutation (181 ns scalar; 207 ns and about
  parity), and not kept. `docs/GRAVIOLA.md`, "SHA3-256 on one AVX-512 state",
  records the latencies and the verdict; SHA3-256 stays level with Graviola.
  It also corrects the scalar permutation's cost to about 38 cycles a round.

- **ML-KEM key generation is faster with its pairwise consistency test on
  (about 0.42 to 0.59 of Graviola's rate on x86-64, from 23.2 to 16.9 us for
  ML-KEM-768; 0.35 to 0.45 without AVX-512).** The test still runs on every
  generated key and refuses every single-bit corruption tested below. It is
  weaker in one respect: the three `H(ek)` computations now share permutation
  calls, so a fault common to every lane of one call could let a wrong stored
  `H(ek)` through at generation; such a key is refused at its first
  decapsulation, which recomputes the hash and fails closed. The Keccak calls in it that
  need only the public key (`H(ek)` three ways and `A^T`) now run in one
  lane schedule rather than three chains in series, the decapsulation in the
  test no longer computes the rejection key `J(z || c)` that its comparison
  never reads, and the test's encryption and re-encryption share one fresh
  expansion of `A^T` (none of key generation's own values is reused; the
  fault-coverage argument is in `docs/GRAVIOLA.md`, "ML-KEM key generation
  with the pairwise test, 2026-10-18"). The public `decapsulate` and
  `encapsulate` are unchanged. A new test flips one bit in each of the secret,
  `t`, the seed, the copy of `ek` in `dk` and the stored hash, and requires
  both forms of the test to refuse each.

### Not done

- ML-KEM's NTT layer contracts and whole-polynomial `byte_encode` /
  `byte_decode` round trips were tried and did not reach a verdict in the time
  each run was allowed; they are not in the tree (`docs/PROOFS.md`).

### Fixed

- **No build for bare-metal x86-64.** `ironcrypto --no-default-features`
  did not compile for `x86_64-unknown-none`: that target has no SSE, and
  LLVM cannot lower the AVX-512 IFMA assembly of Curve25519's four-lane
  field there (`ic-ec/src/f51x4.rs`, "scalar-to-vector conversion
  failed"). On an x86-64 target without SSE2, `ic-ec` now takes the
  portable field, as under `--cfg ic_ec_portable`. Nothing is lost: without
  `std`, CPU features are detected at compile time only, and such a target
  enables none, so the MULX and IFMA paths could never have run there. The
  P-256 and P-384 four-lane kernels used only under `std` or `ct-probes`
  are no longer compiled without them, which no_std x86-64 builds reported
  as never used. CI and `scripts/check.sh` now cross-compile to
  `x86_64-unknown-none`.
- **Key material that outlived its owner.** The AES-NI and ARMv8 round keys
  were `Copy` with no `Drop`, so every hardware AES key schedule stayed in
  memory after its cipher was dropped; the portable schedule was wiped, and
  docs/ARCHITECTURE.md said all of them were. They are no longer `Copy`, and
  are wiped on drop. A SHA-512 state dropped unfinalized kept its message
  schedule, which for a keyed HMAC-SHA-384/512 begins with the key XOR the
  pad; the schedule is now wiped on drop rather than in `finalize`, so a
  finalized state is still wiped once. HMAC_DRBG left its new K and V in
  `Copy` tags on the stack; CTR_DRBG wiped its new K and V, keystream blocks
  and seed material only on success; `Rng::from_os` wiped its OS entropy only
  on success. Each is wiped on every path now. Tests observe the AES and
  SHA-512 wipes at drop, and fail with either wipe removed. Found by an audit
  for a consumer asking what is wiped (AirCom's O12).

## 0.3.2

A compatible release: no API is removed or changed in signature, and no
algorithm is added. ML-KEM's Keccak calls run eight lanes wide on AVX-512,
NIST-curve ECDH key preparation takes one inversion instead of four, and 25
new Kani proofs cover ML-KEM's arithmetic and P-384's field addition,
subtraction and closing reduction.

### Added

- **Kani proofs for ML-KEM and P-384** (`docs/PROOFS.md`; `scripts/kani.sh`
  now includes `ic-mlkem`). ML-KEM: Montgomery and Barrett reduction,
  `fqmul`, the conditional subtraction of `q`, the zeta table's range, the
  NTT butterfly's value and bound, `Compress_d` and `Decompress_d` against
  FIPS 203 equations 4.7 and 4.8 for every `d` (with the decryption error
  bound), `reduce_12`, group packing at widths 1, 4, 5, 10, 11 and 12, and
  the 32-byte selection of implicit rejection. P-384: `add_raw` and
  `sub_raw` for the field and the scalar ring, and the closing subtraction
  of the Montgomery multiplication. Each was checked to fail on a mutated
  implementation. Not proved: P-384 multiplication, the whole ML-KEM NTT.

### Fixed

- Two comments were wrong and the proofs found them: `barrett_reduce`
  returns values in `[-1665, 1665]`, not `[-q/2, q/2]` (the code is
  unchanged), and `compress`'s multiplier 40318 is `ceil(2^27 / q)`, not the
  floor.

### Performance

- **ML-KEM runs its Keccak calls eight lanes wide on AVX-512.** A new
  hidden type, `ic_hash::KeccakX8`, permutes eight states with one `asm!`
  block that holds all 25 lanes in `zmm0`-24 for the 24 rounds
  (`crates/ic-hash/src/sha3/zmm.rs`, generated by
  `scripts/gen_keccak_x86.py`); eight states cost what four do on the Zen 5
  part measured (194 ns). `ic-mlkem`'s lane scheduler is now generic over the
  width and takes eight lanes only where its estimate says that saves
  permutations. ML-KEM-768 key generation without the pairwise test went from
  1.03-1.09-1.13 of Graviola 0.4.1's speed to 1.11-1.18-1.26 (minimum, median,
  maximum over seven alternated rounds); with the pairwise test, which is
  unchanged and still runs on every generated key, from 0.39-0.40-0.44 to
  0.42-0.42-0.46. SHA3-256 is unchanged (a single serial sponge). A CPU
  without AVX-512 and `--cfg ic_no_avx512` take the four-lane path as
  before. Results, profile and what did not pay: `docs/GRAVIOLA.md`, "ML-KEM
  on eight Keccak lanes, 2026-10-17".
- `scripts/ct-audit` and `scripts/check-ct.py` gain `ct_keccak_x8_permute`,
  which is also held to the vector-register wipe check.

### Changed

- Preparing an ECDH public key (`PreparedPublicKey::new`, all three NIST
  curves) now normalises its sixty-four multiples with one field inversion
  instead of four (one per window; Montgomery's trick across the windows).
  The values are identical. P-384 preparation measured about 8 percent faster
  under an interleaved A/B (median 77.3 to 69.0 microseconds, x86-64, eight
  rounds); it is still about one agreement's cost and about twenty times
  Graviola's parse of a key, because the work is the roughly 360 point
  operations that build the windows, not inversions. Public-point data only;
  no secret is involved.
- ML-KEM internals refactored into units the proofs can call, with the same
  behaviour: `normalize_coefficient`, `ntt_butterfly`, `select_key`.

## 0.3.1

A compatible release: no API is removed or changed in signature, and no
algorithm is added. It raises `ic-rustls`'s rustls requirement to 0.23.46
for four rustls advisories; see **Security**.

### Security

- **`ic-rustls` requires rustls 0.23.46.** rustls 0.23.45, the version
  0.3.0 required and resolved, has four advisories fixed in 0.23.46:
  RUSTSEC-2026-0346 (`Debug` impls for client session values expose TLS
  secrets), -0347 (buffered application data sent to the outer server after
  an ECH rejection), -0348 (Brotli certificate decompression can allocate up
  to 1 GiB before authentication) and -0349 (an unauthenticated ServerHello
  can downgrade later connections to classical key exchange). 0.3.0's
  requirement, `0.23.45`, already admits 0.23.46, so a dependent's
  `cargo update -p rustls` fixes it without a new IronCrypto. The offline
  floor table in `scripts/advisories.sh` now holds 0.23.46, so a build that
  resolves an older rustls fails `scripts/check.sh`. Found by `cargo audit`
  in that script, which reports and does not gate.
- **Vector registers and stack buffers are cleared after secret-handling
  kernels.** Hardening, not a vulnerability fix: no code read the values
  left behind, but a later disclosure (a register file saved at a context
  switch and dumped, a speculative read) should find zeros. The AES-GCM
  kernels end with `vzeroall` (256- and 512-bit) or a `pxor` of every
  `xmm` register (128-bit), once per call, clearing round keys, keystream
  and GHASH state; Ed25519 signing's AVX2 table read and RSA's AVX2 table
  reads with `vzeroall`, its SSE2 reads with `pxor`; RSA's IFMA
  exponentiation once at its end; the P-256/P-384 IFMA multiplications
  once at their end (after each kernel cost P-384 ECDH about 2.5 percent).
  The P-256/P-384 MULX/ADX multiplications wipe their working buffer on
  return, and the AVX2 ChaCha20 kernel's keystream array is wiped once per
  message. `scripts/check-ct.py` now also checks, on 30 x86-64 probes,
  that the last kernel block zeroes every vector register the probe's
  blocks name; tests fail if a buffer wipe is removed. Measured at parity.
  The SHA-3 four-way permutation's spill slots are the compiler's own, and
  no source-level wipe reaches them; the next entry covers them by depth
  (docs/CONSTANT_TIME.md, "Registers and stack after a kernel").
- **Dead stack below ML-KEM, ML-DSA and KMAC keyed operations is scrubbed
  (best effort).** Hardening, not a vulnerability fix: `ic_core::stack_scrub`
  zeroes the bytes directly below the calling function's stack pointer after
  each one-shot ML-KEM keygen, encapsulation and decapsulation, each ML-DSA
  signature and key generation (hosted builds), and each KMAC tag. That is
  where the four-way SHA-3 permutation's spilled state had been left for a
  later stack disclosure to find. It reaches only the frames within its
  window: 32 KiB for ML-KEM key generation (all parameter sets) and for every
  ML-KEM-1024 operation, 16 KiB for ML-KEM-512 and ML-KEM-768 encapsulation
  and decapsulation, 64 KiB for ML-DSA, 2 KiB for KMAC. Measured residue
  below the caller's frame is now zero for every ML-KEM operation, apart from
  9 to 11 code-address bytes in the public function's own frame that no scrub
  inside it can reach. It does not reach the caller's own frame, registers or
  the heap, and it is not a constant-time property. Costs about 0.4 to 0.8
  microseconds for a 32 KiB ML-KEM call, 0.3 for 16 KiB, and about 40
  nanoseconds per KMAC tag (docs/CONSTANT_TIME.md, "Stack scrubbing after
  SHA-3's keyed uses").

### Changed

- **Every `unsafe` block and `unsafe fn` now states what its caller must uphold.**
  Each has a `// SAFETY:` comment or a `# Safety` doc section naming the
  precondition (a CPU feature, a length, a pointer's validity), and
  `scripts/check-safety-comments.py`, run by `scripts/check.sh`, fails on any
  that lacks one. Comments only; no code changed.
- **Security review follow-ups in the x86-64 P-256, P-384 and RSA code.** The P-256 and
  P-384 multiplications keep their secret-derived temporaries (digit array, scalar bytes,
  selected entry) in a volatile-wiping guard, wiped on every exit path; the IFMA probe calls
  an unchecked vector clear instead of building an `Ifma` token; the point generators assert
  that every declared output is written; the verification chain indexes its slots by name.
  Measured within noise on P-256 and P-384 ECDH and signing, with and without AVX-512.

### Added

- **P-256's portable field multiplication and squaring are proved end to
  end**, modulo two argued steps (docs/PROOFS.md, "The products"). The
  schoolbook is split into a linear part, proved in Kani with the 64-by-64
  multiplication inside `mac` replaced by an arbitrary product no larger than
  `(2^64 - 1)^2` and logged in a ghost log (the schedule of products and
  their sum at the right weights; CaDiCaL 73 s for `mul`, Bitwuzla 446 s for
  `square`), and a nonlinear part, the polynomial identities `sum a_i b_j
  2^(64 (i + j)) = a b` and its squaring form, proved over the integers by Z3
  5.1.0 and cvc5 1.4.2 (`crates/ic-ec/proofs/smt/`, with `run.sh` and two
  negative controls that must be `sat`). With `reduce`'s proved contract and
  the domain lemma (now 87 s), `mul` and `square` return `out < p`,
  `2^256 out = a b mod p`. Argued, not machine-checked: the step from "every
  product in the bound" to "the true product", and the final substitution
  into `reduce`'s contract, whose harness gave no verdict in 30 minutes on
  Bitwuzla. Four mutations of the schoolbooks
  (columns swapped, a carry dropped, a diagonal doubled, a cross product not
  doubled) each make their proof fail. The schoolbooks became macros
  (`schoolbook!`, `schoolbook_square!`) so that the proofs can reach them
  without changing the compiled code: the release assembly of `ic-ec` is
  byte-identical on x86-64 and aarch64 (a function would have changed
  `mul`'s inlining). `scripts/kani.sh` now also passes
  `--no-assert-contracts`. The x86-64 assembly is still not proved.

- **`--cfg ic_no_avx512`, for testing and measuring only.** Set through
  `RUSTFLAGS`, it makes every AVX-512-family detection report false: the
  sixteen-block ChaCha20 kernel and the 512-bit AES-GCM kernel (`ic-cipher`),
  SHA-3's AVX-512VL permutation (`ic-hash`), the IFMA RSA exponentiation
  (`ic-rsa`), the IFMA Curve25519 field and the IFMA P-256 and P-384 scalar
  multiplications (`ic-ec`). The AVX2, VAES-256 and MULX/ADX paths then run
  on a CPU that has AVX-512. Nothing else changes: it
  is not a Cargo feature, reads no environment variable, and is not a
  production setting. The four crates declare it in their check-cfg lints;
  the `ic-ec`, `ic-rsa`, `ic-cipher` and `ic-hash` test suites pass under it,
  and two tests assert that the 512-bit kernels stay off. The bench header
  prints the X25519, P-256/P-384 and RSA-2048 backends. `docs/GRAVIOLA.md` ("Without
  AVX-512") has the measured effect on the Graviola comparison.
- **`ic_ec::nist_backend()`**, which says which P-256 and P-384 scalar
  multiplication is live: `NistBackend::Ifma`, `MulxAdx` or `Portable`, as
  `curve25519_backend()` does for X25519. A published vector passes on
  whichever path runs, so it cannot say which did.
- **ARMv8 backends for SHA-256, SHA-512 and GHASH**, beside the existing
  ARMv8 AES one and behind the same off-by-default `aarch64-crypto` feature
  (now on `ic-hash` too; `ironcrypto`'s forwards to both). SHA-256 uses
  `SHA256H`/`SHA256H2`/`SHA256SU0`/`SHA256SU1`, SHA-512
  `SHA512H`/`SHA512H2`/`SHA512SU0`/`SHA512SU1`, and GHASH `PMULL`/`PMULL2`
  over bit-reversed operands, eight blocks per reduction as on x86-64. All
  are intrinsics stable at the 1.87 MSRV, selected by runtime detection
  (`sha2`, `sha3`, `pmull`), with the portable code as fallback and
  reference. Each kernel's structure is a macro shared with a software model
  of its instructions -- transcribed from the Arm ARM pseudocode for SHA-2,
  from the definition of carry-less multiplication for `PMULL` -- so the
  composition is checked against the portable code on every host, as
  `aes::armv8_model` already did for AES.
- **The ARM backends have been executed**, under QEMU user-mode emulation:
  `scripts/test-aarch64.sh` runs them on `qemu-aarch64 -cpu max` from an
  x86-64 Linux host, including the AES backend, which until now had only been
  compiled. Each SHA kernel equals the portable compression for block counts
  0 to 10, 257 and 1024 from varied states, and through `Sha256`/`Sha512` at
  every message length 0 to 600 bytes and at 64 KiB and 1 MiB, whole and in
  two pieces. AES-GCM on the ARM path equals an SP 800-38D reference built
  from the portable AES and GHASH at every length 0 to 600 for all three key
  sizes, every AAD length 0 to 100, 64 KiB, and nonces of 1 to 129 bytes; the
  SP 800-38D and Wycheproof AES-GCM vectors and the whole facade suite pass.
  Seven mutations -- a wrong round constant in each SHA structure, a wrong
  byte or bit shuffle in each real kernel, GHASH powers in the wrong order, a
  wrong reduction constant -- each failed the tests under QEMU, and the
  model tests also caught the three in shared structure. Nothing has run on
  ARM hardware, and nothing has been measured: emulated timings are not
  performance.
- **Prepared ECDH peer keys for P-256, P-384 and P-521**:
  `ic_ec::p256::PreparedPublicKey`, `p384::PreparedPublicKey` and
  `p521::PreparedPublicKey`. `new` takes the peer's SEC1 encoding,
  compressed or uncompressed, and runs the checks `agree` runs -- length and
  tag, each coordinate below `p`, the curve equation -- then builds sixteen
  affine multiples of the point at each of four spacings across the scalar,
  `Q`, `2^(5m) Q`, `2^(10m) Q`, `2^(15m) Q`, with one inversion per window.
  `agree(private_key, out)` then does only the scalar multiplication, which
  shares its five doublings per position between the four windows: about a
  quarter of the doublings of an unprepared agreement and its mixed
  additions, over the same signed five-bit digits. Each holds 64 affine
  points and nothing secret: about 4, 6 and 9 KiB, not allocated, `no_std`.
  The private key is checked and the secret written exactly as `agree` does.
  Both refuse with `ModuleErrorState` once the module has failed, a key
  prepared before the failure included (`tests/error_state.rs`).

  The additions at the last position are complete, and the rest are
  incomplete by an argument in `nist::gentable::Comb::mul`: an entry and
  the accumulator differ as integers whenever the digit is not zero, and
  their magnitudes are below `n` before the last position. That position
  needs the complete formula, and a test proves it: it searches, on every
  curve, for scalars where the accumulator meets the entry at the last
  position, confirmed by the recoding, and fails if that addition is made
  incomplete. Tests compare the prepared agreement with `agree` byte for
  byte on random keys, compressed and uncompressed, and on edge private
  keys (`1..=40`, `n - 40..=n - 1`, every window boundary); the comb with
  the double-and-add ladder; and Wycheproof's ECDH cases on all three
  curves run through it too, refused where `agree` refuses and the same
  secret where it agrees. Skipping the curve-equation check in `new`,
  spacing the windows one doubling short, writing each entry's `y` with the
  wrong power of `Z`, or making the last position incomplete each fails
  them.

  A probe, `ct_p384_comb_select`, holds the secret digit's read of a
  prepared window to the compiled-code gate on x86-64: 35 probes on x86-64
  alone, 79 there, 211 gating probe/target checks. Its one loop, over the
  sixteen entries, is excused by the counter-loop rule with a ceiling of
  one; a branch on the digit fails it, and so does a second pass. The
  multiplication as a whole is not probed (docs/CONSTANT_TIME.md,
  "Prepared ECDH public keys").

### Performance

- **X25519 without AVX-512: about 3 percent faster, level with Graviola.**
  Two changes to the MULX/ADX ladder (`fe64.rs`), each measured on its own
  against the build without it:
  - The ladder step is inlined into the ladder's loop. It was a call at
    each of the 251 steps, which on Windows saved and restored six
    registers and ran the block's `.p2align` padding as NOPs; the block
    now has no alignment directive, since inside a loop it would pad every
    iteration. 1.5 to 2 percent.
  - `dm * sn` and `sm * dn` stay at five limbs, the fold by 38 alone
    (below `39 * 2^256`), and their sum and difference finish the
    reduction with one fold each, the difference biased by `128 p` to stay
    positive (`fe_mul5!`, `fe_add5_fold!`, `fe_sub5_fold!`). About 1
    percent.

  `graviola-25519` with `--cfg ic_no_avx512`, the build before and after
  alternated, eleven rounds, IronCrypto's rate over Graviola's within each
  run: 0.964-0.966 to 0.992-0.994 as built, 0.963-0.966 to 0.989-0.994
  with `-C llvm-args=-align-all-functions=6`. The default build, which runs
  X25519 on IFMA, read 1.14-1.15 in both. Tried and not kept, their effects
  inside the spread of rounds or worse: a squaring with three of its six
  cross products made without additions (0.3-0.7 percent by median), the
  additions' carry fold by `CMOV` instead of `SBB`/`AND` (about 0.4), and
  two cheaper folds for `121666 e + dd`. A new test,
  `the_text_kernels_agree_with_the_five_limb_field`, runs the assembly text
  itself on edge values and edge-biased random limbs; a squaring that
  dropped its last carry had passed every X25519 test.

- **ECDSA P-256 and P-384 verification: one chain of doublings, and ahead
  of Graviola without AVX-512.** Profiled first under `--cfg ic_no_avx512`
  (`where_verification_spends_its_time` in `nist/ecdsa.rs`, loaded Zen 5):
  a P-256 verification was 26.5 us, of which `u2*Q` 21.3 (256 doublings,
  about 43 Jacobian additions and their table) and `u1*G` 3.4 (43 mixed
  additions from the signing table), `s^-1` 0.8, and decoding, digest and
  the final `x` comparison (already without an inversion) under 0.2 between
  them. P-384 was 111.6 us, and 13.0 of it was `s^-1`: P-384's scalar ring
  inverts by Fermat. Graviola 0.4.1 runs the two multiplications apart as
  this library did, with a Jacobian window of `Q` built when its key is
  parsed, and three field inversions and a generic modular inverse besides.

  Now (`nist::verify`, `nist::verify_x86`): `u1*G + u2*Q` shares one chain
  of doublings (Straus). `u2` is a width-5 non-adjacent form against `Q`'s
  odd multiples to `15Q`, made affine with one inversion; `u1` a width-8
  form against `G`'s odd multiples to `127G`, affine, in a `static` built
  once beside the generator table (4 KiB on P-256, 6 on P-384). Every
  addition is mixed: on P-256, 256 doublings and about 72 additions in all,
  where there were 256 doublings and 86 additions, 43 of them Jacobian. On
  x86-64 with BMI2 and ADX the chain runs on the generated formulas over one
  buffer, the doubling in place, as the ECDH ladder does; the formulas are
  called, not changed. The recoding reads the scalar in place with a carry
  instead of subtracting and shifting a ten-limb integer per bit (1.1 us to
  0.12 for both forms on P-256), and P-384's verification inverts `s` by
  divsteps (13.0 us to 1.7); signing's `k^-1` is not touched. Measured
  after: P-256 21.5-23.4 us, P-384 79.7-81.1.

  All of it is variable time, which verification's public inputs allow and
  nothing else does: the digits, table indices and the additions'
  exceptional cases branch. The only caller is `Point::mul_double`, whose
  only caller is ECDSA verification; signing, ECDH and key generation reach
  none of it, and the compiled-code gate, which probes the secret paths, is
  unchanged. Tested against the constant-time arithmetic (comb plus ladder
  plus complete addition) and the old separate chains over edge and random
  scalars and points (`0`, `1`, `n - 1`, powers of two and their
  neighbours, `u1 = u2`, `u1 = -u2`, `Q = G`, `Q = -G`, `Q = 2G`), the
  assembly chain and the field-operation chain each, on P-256, P-384 and
  P-521; the carry recoding against the subtraction recoding digit for
  digit at widths 2 to 8; and the ACVP and Wycheproof ECDSA suites, verdict
  counts unchanged. Four mutations each fail them: a negative digit's entry
  not negated, the accumulator-equals-entry case taken as the identity, a
  digit's carry subtracted at the wrong weight, and the top table entry
  read as the one below it.

  Against Graviola 0.4.1 (`bench`, `graviola` and `graviola-p384`, master
  dc22f6b and this build alternated, four rounds each in two layouts (ten
  for the `ic_no_avx512` P-384 rows),
  layout B with `-C llvm-args=-align-all-functions=6`; IronCrypto's rate
  over Graviola's within each run; the machine loaded by other work):

  | | before | after |
  |---|---|---|
  | P-256 verify, `ic_no_avx512`, layout A | 1.08-1.19 | 1.36-1.41 |
  | P-256 verify, `ic_no_avx512`, layout B | 1.18-1.24 | 1.39-1.49 |
  | P-256 verify, default, layout A | 1.19-1.71 | 1.24-1.56 |
  | P-256 verify, default, layout B | 1.10-1.35 | 1.25-1.43 |
  | P-384 verify, `ic_no_avx512` (`graviola-p384`), A | 1.45-1.54 | 1.46-2.30 |
  | P-384 verify, `ic_no_avx512` (`graviola-p384`), B | 1.35-1.52 | 1.90-2.53 |
  | P-384 verify, default (`graviola-p384`), A | 1.44-1.61 | 2.12-2.32 |
  | P-384 verify, default (`graviola-p384`), B | 1.37-1.57 | 1.94-2.00 |

  The default rows' spread is Graviola's: its P-256 verification took 31
  to 47 us across these binaries, IronCrypto's 25.2-28.8 before and
  21.7-25.3 after. Signing and ECDH, which this does not touch, stayed
  level by the same ratios in both layouts; IronCrypto's own P-384 signing
  time read 3 to 5 percent higher in the new binaries in both layouts with
  its ratio unchanged, which is not separated from layout here.

- **Short messages on x86-64: ChaCha20-Poly1305, SHA-256 and HMAC-SHA256
  ahead of Graviola, where they were level.** Each was measured first for
  what it pays per message, with an rdtsc harness taking the minimum of many
  batches (TSC ticks; master's build and this one alternated):
  - *ChaCha20-Poly1305, 64 bytes*: 1048-1079 ticks, of which two calls of
    the portable block function (the Poly1305 key's block and the message's,
    about 260 each with their set-up), Poly1305 key set-up computing `r^2` to
    `r^4` that a short message never uses (85), five blocks of the 26-bit
    Poly1305 and its finish (about 190), and the rest in the module gate
    (6 per check, three checks), key copies, wipes and plumbing. Now
    458-644: a two-block AVX2 kernel (`chacha::avx2::pair`, two blocks side
    by side in each register, the diagonal rounds by `vpshufd`, rounds
    written out) computes block 0, the Poly1305 key, and block 1 in one call
    (357-373 ticks; four blocks, two pairs overlapped, 412-424, for messages
    to 192 bytes); and the tag is computed in radix 2^64 on `MUL`
    (`chacha::poly64`, 89-95 ticks for the five blocks and the finish) for
    associated data and ciphertext together to 256 bytes. Opening checks the
    tag over the ciphertext before the keystream touches it. The keystream
    tail under eight blocks in the bulk path now takes the same kernel, so
    a 256-byte message went from 1855-1909 to 1266-1484 ticks; a lone last
    block stays on the block function, which has the lower latency for one.
    One kernel pair is slower than one scalar block (357 against 260), so
    the bulk path's Poly1305 key stays on the block function.
  - *SHA-256, 64 bytes*: 249-257 ticks; the two SHA-NI compressions are
    most of it, and the overhead was two calls each shuffling the state into
    and out of the instructions' layout, the block buffer and its copy, and
    the wipes. `digest` now pads into a buffer of its own and compresses the
    message's blocks and the padding in one call: 188-193.
  - *HMAC-SHA256, 200 bytes* (both libraries rekeying per call, like for
    like; `Hmac::new` is the keyed object that holds the two pad states, and
    HKDF already keeps one): 907-935 ticks. The public `Mac::mac` and
    `Digest::digest` were the traits' defaults, `new`, `update`, `finalize`,
    so a caller through them never reached the one-pass HMAC path the crate
    has had (`ic_core::traits` now forwards both to the implementation's
    one-shot, behind the same refusal). And on SHA-NI, HMAC-SHA256 is now
    three calls of the compression code: the two key-pad blocks together,
    two independent chains with the outer pad made from the inner in
    registers; then the message's blocks, its padding, and the outer block,
    which is the inner digest and goes from registers into the outer
    compression without being stored and swapped to bytes and back
    (`ic_hash::sha2::x86::hmac_tail`). 677-696 ticks; at 32 bytes 618-640 to
    428-439. A keyed `Hmac` cloned and finished, as HKDF's expansion does
    per block, finishes the same way: 391-403 to 325-338 ticks at 32 bytes.

  `cargo run --release -- graviola` and `graviola-chacha` (bench), master's
  binary and this one alternated in each configuration, five and six
  rounds, on a machine other work loaded to 7-100 percent; IronCrypto's
  rate over Graviola's in the same run, the range across rounds:

  | row | default, before | default, after | `ic_no_avx512`, before | after |
  |---|---|---|---|---|
  | ChaCha20-Poly1305 seal, 64 B | 1.48-1.51 | 2.59-2.64 | 1.34-1.51 | 2.57-2.65 |
  | HMAC-SHA256, 200 B | 0.92-0.93 | 1.21-1.25 | 0.92-0.94 | 1.17-1.24 |
  | SHA-256, 64 B | 0.92-1.03 | 1.35-1.37 | 1.01-1.04 | 1.36-1.37 |
  | ChaCha20-Poly1305 seal, 1 KiB | 2.11-2.14 | 2.05-2.09 | 1.40-1.42 | 1.40-1.41 |
  | ChaCha20-Poly1305 seal, 4 MiB | 2.80-2.84 | 2.68-2.75 | 1.32-1.66 | 1.46 |
  | SHA-256 and HMAC-SHA256, 4 MiB | 0.99-1.00 | 0.99-1.01 | 0.99-1.01 | 0.99-1.01 |

  The long ChaCha20-Poly1305 rows of the default build read two to four
  percent lower in this binary, where their code did not change; in the
  same binaries P-256 ECDH, which nothing here touches, read 1.19-1.21
  before and 1.44-1.50 after, so placement moves rows by more than that.
  The rdtsc harness, which runs the same code in a binary of its own, puts
  1 KiB at 1802-1875 ticks before and 1816-1886 after and 16 KiB level.
  An earlier form of this change did cost the bulk path: with the AEAD's
  tag computed by a function taking the Poly1305 key through memory, the
  `ic_no_avx512` 1 KiB row fell from 1.40 to 1.19-1.20 in every round; the
  bulk path computes its tag inline again, and the short path is out of
  line.

  Tests: the AEAD against the one-block keystream and 26-bit Poly1305 at
  every length to 600 bytes with associated data of every length to 48,
  unaligned, sealed, opened, and refused with a forged tag and the buffer
  wiped; the radix-2^64 tag at every length to 192 with every message bit
  set under the largest clamped `r`, and with `h` placed at `p - 2` to `p +
  4` under `r = 1`, where the tag is known by the rule -- random inputs
  reach `h >= p` with probability about 2^-128, so this is the only test
  that sees the final subtraction (making it never subtract fails that test
  and no other); SHA-224 and SHA-256 one-shot against the portable
  streaming hash at every length to 600; HMAC-SHA256's one pass and its
  finish against HMAC built by hand on the portable compression at every
  message length to 600 and key length to 64. Mutations each failed tests
  and were restored: the Poly1305 key from block 1, a padding boundary of
  55, the refused output not wiped, the fold by four, the outer block's
  length 512 bits, the outer pad constant, the tail's counter step, the
  second pair's counter. The deleted wipe of the one-shot digest's padded
  tail used to pass every test, because no test reads the stack. It is now
  caught: the padded tail, the HMAC pads and states, and the ChaCha20-Poly1305
  keystream and Poly1305 key are each held in a `Scratch` guard whose `Drop`
  is the wipe, and the test build records each guard's drop. Deleting the
  wipe from `Drop` fails `sha2::tests::the_sha_ni_short_paths_wipe_their_scratch`,
  `chacha::tests::the_short_path_wipes_its_keystream_and_key` and
  `hmac::tests::the_generic_one_pass_hmac_wipes_its_pad`. Five new constant-time
  probes (docs/CONSTANT_TIME.md, "Short messages on x86-64"): 119 on
  x86-64, 302 gating probe/target checks.
- **RSA-4096 signing on x86-64 without AVX-512 IFMA: 1.08-1.09 times
  Graviola's rate, from 1.01.** Four changes to the MULX/ADX backend
  (`ic-rsa/src/uint/x86.rs`) and the exponentiation (`uint.rs`):

  1. At 32 words, the primes of RSA-4096 (and an RSA-2048 modulus), the
     product and the square are one level of Karatsuba over the 16-word
     kernels without their reduction: three 1024-bit products (768 `mulx`
     instead of 1024) or squares (408 instead of 528), then the reduction in
     eight-word blocks as before. The middle term's sign is data, so each
     difference of halves is taken as its absolute value with `sbb` and the
     product of the two is added or subtracted by mask, never by branch; for
     the square it is always subtracted. The scratch the callers already
     pass, 130 words, holds the middle product.
  2. On x86-64 with `std`, the exponentiation reads the exponent five bits
     at a time from 16 words up, a table of 32 entries: a fifth of a
     multiplication per bit instead of a quarter. Elsewhere it stays at four
     bits, so that the table stays at 8 KiB of stack on small targets.
  3. The table read on AVX2, where the CPU has it, at the prime widths 16,
     24 and 32 words: entry by entry into four, six or eight `ymm`
     accumulators instead of position by position, which put sixteen loads
     512 bytes apart in a row, all at the same offset in their cache lines.
     A read of sixteen entries at 32 words went from about 225 TSC ticks to
     about 90 (`report_kernel_cycles_at_32_words`); the SSE2 scan stays for
     the other widths and builds without `std`.
  4. Every `asm!` block of the backend and each block's group loop start
     on a 64-byte boundary. Before, the speed of the straight-line kernels
     depended on where they landed: two builds of the same source, from
     different paths, ran the 1024-bit product at 138 and at 343 ns, and one
     build of this change ran RSA-4096 signing at 60% of its speed. Aligned,
     three builds perturbed the same ways (the path, an unrelated constant)
     kept their times.

  Where the time went, before (Callgrind on RSA-4096 signing with MULX/ADX
  forced, and `rdtsc` on the kernels at 32 words on a Zen 5): squarings 70%
  of the instructions, multiplications 22%, the table read 2.4%, the final
  subtractions and glue most of the rest; within a 32-word square, about
  1650 TSC ticks, the reduction was about 1040 and the cross products and
  diagonal about 600; within a product, about 2000, the reduction the same
  and the product about 950. Each step there runs about one `mulx` a tick,
  bound by its two carry chains, so the Karatsuba square, which keeps three
  16-word diagonals and adds the differences and the recombination (about
  80 ticks), came out only about 4% faster than the blocks' and the product
  about 6%. The reduction, two thirds of either, is unchanged; Graviola's
  is the same shape.

  Measured with `RUSTFLAGS="--cfg ic_no_avx512" cargo run --release --
  graviola-rsa`, the build before this change and this one alternated,
  three rounds, each run pinned to one core at high priority on a Zen 5
  that other jobs were using; IronCrypto's rate over Graviola's within each
  run:

  | | before | this change |
  |---|---|---|
  | RSA-2048 sign | 1.11-1.12 | 1.12-1.14 |
  | RSA-2048 verify | 1.11 | 1.14 |
  | RSA-3072 sign | 2.38-2.41 | 2.49-2.51 |
  | RSA-3072 verify | 2.99-3.00 | 2.99-3.02 |
  | RSA-4096 sign | 1.01 | 1.08-1.09 |
  | RSA-4096 verify | 2.90-3.19 | 3.16-3.19 |

  IronCrypto's own RSA-4096 signature went from 2118-2132 us to 1973-1992 us
  in the same runs; RSA-2048 signing is level, 294-296 us against 293-295.
  This is ahead at 4096 bits, not far ahead. The default build, where
  AVX-512 IFMA runs RSA-4096's primes as a whole exponentiation, is
  unchanged (1.77-1.78 before and after); so are its RSA-2048 and RSA-3072
  rows.

  Tests: the 32-word kernels against the portable CIOS product and square
  and against the eight-word blocks, over 400 moduli with operands whose
  halves compare every way (equal, high below low, high above low) and
  carry-heavy halves; the unreduced Karatsuba product and square against
  schoolbook arithmetic for every combination of all-ones, zero, top-bit
  and random halves; the absolute difference, its mask and the 16-word
  pieces alone; both table reads at 16 and 32 entries at every width. The
  CAVP PSS, ACVP and Wycheproof RSA suites pass with and without
  `--cfg ic_no_avx512`. Eleven deliberate breaks -- the product's middle
  term with the wrong sign, the square's added, the carry into the top
  quarter dropped, the carry through it dropped, either operation's halves
  swapped, the difference's mask stuck at zero, the overflow chain's carry
  left out of the top word, the AVX2 read's entry stride halved, the SSE2
  read's second half misplaced, the five-bit window's bits from the next
  word dropped -- each fail them. Compiled-code gate: six new x86-64
  probes, 120 there and 303 probe/target checks in all
  (docs/CONSTANT_TIME.md, "RSA-4096's primes by Karatsuba"). Valgrind:
  a new `ic-rsa-4096-sign-adx` case reports the same one verdict as the
  RSA-2048 cases (docs/CTGRIND.md).
- **P-256 and P-384 on x86-64 without AVX-512 IFMA: ECDH and P-256 signing
  ahead of Graviola.** Profiled first under `--cfg ic_no_avx512` on the Zen
  5: a P-384 ECDH was 385 doublings (about 65 percent), 77 additions (25),
  the window, the inversion and the reads. The field operations were level
  with s2n-bignum's instruction for instruction -- the same rows of `MULX`
  on `ADCX`/`ADOX`, the same two-`MULX` reduction per word -- but the
  doubling ran at 0.91 of Graviola's rate and the addition at 0.86, and a
  multiplication's time was the core's throughput on carry-flag
  instructions rather than a chain: two independent doublings interleaved
  operation by operation ran no faster than one after the other. So the
  changes cut instructions and let the core overlap the ones left:

  - Every final correction in P-384's field adds `2^384 - p` into copies and
    takes them by `cmovnz` where the sum carries out of the top word: one
    carry chain where subtracting back through a mask took a second.
  - The doubling's three fused `c*a - d*b` operations, now on P-256 too
    (they replace four multiplications by 3, 4 and 8 and three
    subtractions), fold their top word once with the quotient estimate
    `t + 1` and correct once through a mask, in registers.
  - The formulas' operations are reordered (same values, so the same words)
    to put independent work between a step and the next: P-384's doubling
    7 percent faster, the addition 5 and the mixed addition 7.
  - The variable-base multiplications (`p256_x86::mul_scalar`,
    `p384_x86::mul_scalar`) and P-256's generator table (`table_mul`) run on
    one buffer, the accumulator in the first slots, five doublings in place
    (`double_in_place_adx`) and one addition per digit, where the generic
    loop copied every point into a fresh buffer per formula. P-384's window
    is affine (`AffineWindow`): building it costs one inversion and about a
    hundred multiplications more, and each of the 76 additions after it is
    a mixed one, 3.5 percent of a multiplication less. On P-256 the same
    sum, estimated from the measured costs, comes out even, and the window
    stays Jacobian.
  - The divsteps of the inversions run in rounds of up to 19 steps on the
    low bits of `f` and `g` packed with their rows of the matrix, and on
    x86-64 each round is assembly whose decisions are `cmov`s: P-384's field
    inversion 2.2 to 1.55 us, P-256's about 1.0 to 0.8. The packing alone,
    its decisions still masks, changed nothing: a step's time was the chain
    from `g`'s parity through its mask to the next `g`.

  Measured against Graviola 0.4.1 under `--cfg ic_no_avx512` on a loaded
  Zen 5, the build before and after alternated, `graviola-p384` four rounds
  and `graviola` three, each in two layouts of the bench binary (as built,
  and with every function aligned to 64 bytes), IronCrypto's rate over
  Graviola's: P-384 ECDH against Graviola's key parsed once 0.84-0.90 to
  1.00-1.04 and 0.91-1.04 to 1.16-1.25 (`graviola-p384`), both from key
  bytes 0.93-1.05 to 1.07-1.09 and 0.96-1.09 to 1.20-1.21; P-256 ECDH
  0.97-1.05 to 1.05-1.22 and 0.94-0.99 to 1.20-1.23; ECDSA P-256 sign
  0.98-1.08 to 1.11-1.13 and 0.96-1.04 to 1.10-1.15. Ahead in both layouts,
  then, and against Graviola's parsed P-384 key by little in one of them.
  The default IFMA build, which this does not change but for the inversion
  and the field corrections, did not move outside its noise, nor did P-521.
  docs/GRAVIOLA.md ("P-256 and P-384 without AVX-512, 2026-10-14") has the
  tables, the profile and what was tried and not kept.

  Correctness: the doublings in place against `Point::double_formula` word
  for word; P-256's multiplications against the generic ones word for word
  and P-384's as points, on the edges of the scalar range and 1,000 random
  scalars, called directly so a CPU with IFMA runs them; the fused
  operations on inputs built on both sides of their fold's carry
  (`nist/fold_edges.rs`), which random inputs reach once in 2^27 on P-256
  and never on P-384; the assembly rounds against the Rust packed steps,
  the packed batches against the divsteps on exact integers, and the packed
  fields at their extremes. Sixteen mutations each failed the tests
  (docs/FIPS.md has the list); two of them, the fold's carry through the
  top word on each curve, only the built inputs catch, and one, the field
  extraction one bit short, only the extremes. CAVP and Wycheproof ECDH
  and ECDSA pass in the default build, under `ic_no_avx512` and under
  `ic_ec_portable`. Five new constant-time probes (docs/CONSTANT_TIME.md,
  "P-256 and P-384 without IFMA, on one buffer"): 119 on x86-64, 302 in all.

- **Ed25519 signing on x86-64 without AVX-512 IFMA: ahead of Graviola.**
  Two changes. (1) The basepoint multiplication on the MULX/ADX field takes
  signed radix-32 digits against 26 windows of sixteen affine Niels points
  (39 KiB, built on first use) instead of radix 16 against 32 windows of
  eight: 26 steps of two interleaved mixed additions instead of 32, and five
  doublings at the end instead of four. A sixteen-entry read is affordable
  because it no longer runs between the additions: the profile showed the
  separate eight-entry read and the addition summing exactly, the next read
  out of the out-of-order window's reach, so the read of the next window is
  now placed inside the addition's assembly block, in `ymm` registers on
  AVX2 (`fe64::edwards::madd_ext2_scan`), blended under masks while the
  integer units multiply. Basepoint multiplication alone, the two forms
  alternated in one process under load: 3.23-3.26 to 2.68-2.71 us (1.20x).
  CPUs with BMI2 and ADX but no AVX2 keep the radix-16 path. (2) The scalar
  arithmetic modulo L on x86-64 runs on four 64-bit limbs with 128-bit
  products, reduced by Barrett's method with one final masked subtraction
  (the quotient estimate is at most one short for this L; the argument and a
  test that checks its premise are in `scalar.rs`): `reduce_wide` 80 to 13
  ns, `mul_add` 100 to 21 ns. The portable 21-bit code remains on every
  other target and is the tests' reference. Measured against Graviola 0.4.1
  with `--cfg ic_no_avx512` on a loaded Zen 5 (`graviola-25519`, base and
  new binaries alternated, three rounds), IronCrypto's signing rate over
  Graviola's: 0.90-0.91 before, 1.07-1.10 after. X25519 and verification
  unchanged within noise. The default IFMA build signs through the IFMA
  path and gains only the scalar arithmetic: 1.22-1.33 to 1.31-1.41.
  Tests: each new block limb for limb against the generic read and the
  addition then the read, every digit pair in every window; the digits
  against the scalar; both basepoint forms against the generic one; the
  64-bit scalar functions against the portable ones and long division at
  the edges (multiples of L and their neighbours, powers of two from 2^251
  to 2^511, limbs at extremes) and over four million random inputs; the
  Barrett constant recomputed from L. Three new constant-time probes
  (docs/CONSTANT_TIME.md, "Ed25519 signing on AVX2").

- **P-256 and P-384 scalar multiplication on AVX-512 IFMA**: ECDH from key
  bytes, ECDH with a prepared key, and signing's `k * G`. Four field
  elements to a `ymm` register (`VPMADD52LUQ`/`VPMADD52HUQ`; P-256 five
  52-bit limbs, Montgomery with R = 2^260 and the reduction itself on IFMA;
  P-384 eight 48-bit limbs reduced by p's shape), each point formula one
  `asm!` block -- doubling, addition, mixed addition, a four-accumulator
  mixed addition for the generator table, the conversions in and out --
  generated with its schedule and register allocation by
  `scripts/gen_nist_ifma.py`, which tracks every limb's bound, simulates
  the emitted code against its own arithmetic before writing it, and uses
  `ymm0`-`ymm15` only. Selected at run time (`ic_ec::nist_backend()`);
  `--cfg ic_no_avx512` turns it off; MULX/ADX stays the path elsewhere, and
  verification, which these do not touch, runs there too. The digit
  recoding, the windows and the argument for which additions may be
  incomplete are those of the `Fp` multiplications; the one complete
  addition per multiplication is made in the `Fp` form.

  Correctness: each field kernel against the word-loop and MULX field over
  4,194,304 random P-256 and 2,097,152 P-384 pairs and 265 edge pairs; each
  point kernel against the `Fp` formulas (50,000 and 20,000 random, the
  four-lane one 12,500 and 5,000); the three multiplications against the
  `Fp` ones on 1,351 and 879 scalars: 0 to 40, n - 40 to n - 1, scalars of
  one repeated byte and powers of two, then random; and the CAVP and
  Wycheproof ECDH and ECDSA suites, which now run on this path. The suites
  pass in the default build, under `ic_no_avx512` and under `ic_ec_portable`. Seven mutations of
  the generated kernels (a dropped carry, a wrong reduction constant, a
  permuted lane, a wrong fold shift, a dropped high product, an
  unconditional blend, a wrong conversion constant) and two of the Rust
  around them (a packing shift, a sign mask) each failed the tests.

  Measured against Graviola 0.4.1 in the same process, Ryzen 9 9900X, the
  build before (master f3be6ed) and after alternated over three rounds of
  `graviola` and six of `graviola-p384`, load 35 to 96 percent from other
  work. IronCrypto's rate over Graviola's within a run, before -> after:
  P-256 ECDH from key bytes, both parsing, 1.03-1.04 -> 1.22-1.28; against
  Graviola's key parsed once, 0.94-1.00 -> 1.16-1.21; ECDSA P-256 sign
  0.87-1.11 -> 1.20-1.22; P-384 ECDH from bytes 0.88-1.04 -> 1.26-1.42, and
  against Graviola's key parsed once 0.84-0.90 -> 1.17-1.24; ECDSA P-384 sign
  2.32-2.64 -> 2.34-3.14. Prepared keys: P-256 2.25-2.67 -> 2.50-2.57,
  P-384 1.87-2.25 -> 2.26-2.71. IronCrypto's own times, before -> after:
  P-256 ECDH 26.7-27.3 -> 21.8-22.2 us, P-256 signing 7.5-9.3 -> 6.4-6.6 us,
  P-384 ECDH 88.3-93.5 -> 65.0-67.0 us, P-384 signing 36.2-46.0 -> 32.6-39.3
  us, prepared P-384 35.0-42.8 -> 30.2-35.3 us; prepared P-256 is level
  (9.8-11.5 -> 10.1-10.4 us), as it was in-process (the comb alone about
  1.0x): it is mostly mixed additions from a table read in the `Fp` form,
  each entry converted on the way in, and on P-256 that leaves the lanes
  nothing measurable to gain. Under `--cfg ic_no_avx512` the two builds are level on
  every P-256 and P-384 row (P-256 ECDH 27.5-28.5 against 25.1-25.9 us,
  signing 7.5-7.8 against 7.6-7.7, P-384 ECDH 87.4-114.9 against
  87.9-92.9), as they should be, since that path did not change.

  Two cautions from these runs. Graviola's own timings moved between bench
  binaries that differ only in IronCrypto's code: its ECDSA P-256 verify
  took 46 to 47 us in some builds and 30 to 31 in others, and in one
  round of runs its P-384 ECDH took 104 to 119 us against 77 to 84 in the
  others, which an in-process check (Graviola timed before any IFMA code
  ran, straight after, and two seconds after) did not tie to running the
  IFMA kernels. And the layout of this library's code moves it too: making
  `ic_no_avx512` compile the IFMA paths out took P-256 ECDH on MULX/ADX
  from 25 to 44 us with that code's source unchanged, so the cfg was left
  answering no at run time instead, as a CPU without IFMA does. Read the
  ratios as ranges, and a single run of either library with suspicion.

  Tried and not kept, each measured: P-256 in radix 2^48 (slower), kernels
  that fuse several doublings or a doubling and an addition (no gain, 27 KB
  of code), longer or merged dependency chains in the scheduler, and
  weighting its register eviction.
- **ECDH with a prepared peer key takes about 40 percent of the time** of
  an agreement from key bytes, on P-256, P-384 and P-521 alike. Measured
  in-process, the two interleaved over twenty rounds on a loaded machine,
  best of each (x86-64, Zen 5): P-256 34.9 to 13.9 us, P-384 121.8 to 48.6
  us, P-521 731 to 309 us; preparing a key cost 33, 107 and 751 us, about
  one agreement. Against Graviola 0.4.1 in the same runs, P-384 ECDH with
  the key prepared on both sides runs at 1.74 to 2.78 times Graviola's rate
  across nine rounds, and P-256 at 2.20 to 2.64 across three; from key
  bytes, each library parsing per call, P-384 is level, 0.89 to 1.39.
  Graviola's parsed key is sixteen Jacobian points built in about 4 us;
  this one is sixty-four affine points built in about one agreement, so the
  prepared row is a trade of memory and set-up for speed, not like for like
  (docs/GRAVIOLA.md). New bench rows give both comparisons: each library
  parsing per call, and each with its key prepared.

  Unprepared operations are unchanged: an A/B of the build before and
  after, alternated over ten rounds, put P-256, P-384 and P-521 ECDH,
  signing and verification each at parity (medians 0.98 to 1.08). An
  affine window with mixed additions inside the unprepared multiplication
  was tried: level on P-256 and P-384 (best of 30 interleaved rounds, 32.4
  against 32.2 us and 111.6 against 110.7 us), slower on P-521 (658 against
  622 us), where the window's inversion costs more than the cheaper
  additions save. It was not kept.

### Performance

- **Curve25519 on MULX/ADX, the backend for x86-64 CPUs without AVX-512
  IFMA.** Measured against Graviola 0.4.1 with `--cfg ic_no_avx512` on a
  loaded Zen 5, alternating batches (`bench`, `graviola-25519`), three
  rounds, IronCrypto's rate over Graviola's before and after: Ed25519
  signing 0.74-0.78 to 0.84-0.93, verification with the key held on both
  sides 1.07-1.18 to 1.12-1.19, one-shot 1.00-1.03 to 1.02-1.05, X25519
  0.95-0.97 to 0.97-1.02. Not ahead on signing or X25519; docs/GRAVIOLA.md
  ("Curve25519 on MULX/ADX") has why. The default IFMA build moved by noise
  or a little up in the same rounds (X25519 1.42-1.47 to 1.46-1.50,
  signing 1.21-1.24 to 1.23-1.32, verification with the key held 1.49-1.57
  to 1.66-1.71).
  - Signing's table read is one assembly block, `fe64::edwards::select`:
    eight entries scanned by `CMOV`, the sign applied by `CMOV`, about 12 ns
    against 20 for the generic Rust scan. Probed (`ct_ed25519_fe64_select`).
  - The field inversion runs its divsteps twenty at a time on words that
    pack `f` or `g` with their row of the transition matrix, so one
    addition moves all three: half the instructions a step, and the step's
    chain an addition, two `CMOV`s and a shift. 600 steps where there were
    590, still above the bound. About 0.75 us against 1.05. Compared with
    Bernstein and Yang's definition on whole integers over 400,000 inputs
    (`packed_divsteps_agree_with_the_definition`), and with Fermat's
    inversion as before.
  - X25519's ladder takes the bits clamping fixes as fixed: bit 254 is a
    doubling alone, and bits 2 to 0 three doublings after the last
    selection, so 251 full steps run instead of 255. The four-limb ladder
    and the dispatch now require a clamped scalar, which every caller
    passes; the tests give those two clamped scalars and the others both.
  - The Edwards blocks fold the carries of their additions and
    subtractions once where the operands' bounds allow it, which is all of
    them but one in the doubling.
  - Verification no longer decompresses R where the field inverts by
    divsteps: it compresses `[S]B + [k](-A)` and compares bytes, an
    inversion where R's square root is an exponentiation. R is decoded only
    if the bytes differ, to report why; the verdicts and error kinds are
    the same. On the portable field, whose inversion is an exponentiation,
    one-shot verification keeps decompressing the key and R together.
  - `bench`: `graviola-25519`, the Curve25519 rows alone in alternating
    batches, and a verification row with the key held on both sides.
  - Fifteen mutations, each caught by the tests: wrong table entry, sign
    swap and fold constant in the select; the fold constant in the
    one-fold addition; the doubling's sign, the ladder's starting bit and
    final doublings; the divstep conditions, unpacking rounding and matrix
    scale; and the verdicts. Inserting a branch into the select, the
    doubling or the divsteps fails the compiled-code gate. 36 probes on
    x86-64 alone, 80 there, 212 gating probe/target checks.
- **`--cfg ic_no_vaes`, for testing and measuring only**, in `ic-cipher`:
  VAES detection reports false as well, so AES-GCM runs the eight-block
  AES-NI kernel that CPUs without VAES (Skylake, Zen 2) run. Declared in the
  crate's check-cfg; a test asserts the kernel it selects; docs/CI.md has the
  command. The bench gains `graviola-gcm`, the three AES-GCM sealing rows
  alone, best of 15.

### Performance

- **AES-GCM on x86-64 without AVX-512 leads Graviola, and the 512-bit
  kernel is faster.** The eight-block (AES-NI, `PCLMULQDQ`) and
  sixteen-block (VAES, `VPCLMULQDQ` on `ymm`) loops are now assembly
  (`ic-cipher/src/gcm_x86_asm.rs`), one `asm!` block per seal or open: the
  intrinsic versions kept the stitched step out of line, passed all eight
  AES states through the stack every iteration, and multiplied four times a
  block. Each product is now Karatsuba's, three multiplies. The powers of `H`
  are twisted by `x^-1` at key setup, so a product needs no one-bit
  correction and the reduction is two carry-less multiplies instead of
  `clmul::reduce`'s forty shifts and XORs, which shared the AES pipes; the
  512-bit kernel takes the same reduction (about 9 percent off its time per
  byte). The round count is a const parameter, assembled by `.if`, so the
  loops have no branch on the key size. `E_K(J0)` is computed before the
  bulk loop, where its latency hides, and the tail's AES batch has a fixed
  count per length, held in registers instead of reloaded every round,
  which took an empty message from about 150 cycles to 65.
  IronCrypto over Graviola sealing AES-256-GCM, four rounds, before -> after,
  Graviola on its own AES-NI path where the CPU would have no AVX-512
  (docs/GRAVIOLA.md, "AES-GCM without AVX-512"): AES-NI only, 4 MiB
  0.80-0.84 -> 1.04-1.09, 1 KiB 0.74-0.84 -> 1.09-1.22; VAES-256, 4 MiB
  1.55-1.97 -> 1.99-2.28, 1 KiB 1.24-1.40 -> 1.91-2.08; the default 512-bit
  build against Graviola's AVX-512 path, 4 MiB 1.28-1.38 -> 1.42-1.53, 1 KiB
  1.08-1.10 -> 1.45-1.59, 64 B 1.29-1.36 -> 2.12-2.29. The AES-NI lead at
  4 MiB is narrow. Other schedules were measured and made no difference worth
  keeping, and some earlier single-run readings that seemed to favour them
  were noise; the module notes list them. Tests: every kernel against the
  byte-at-a-time reference, now also at all sixteen buffer alignments; under
  `ic_no_avx512` and `ic_no_vaes` as the default. Sixteen deliberate breaks
  -- a round key, each reduction term, the Karatsuba factor, the counter
  step, a lane offset, the hashed group, the twist, each 512-bit reduction,
  the tail batch -- each fail them. `scripts/check_gcm_twist.py` checks the
  twisted reduction against SP 800-38D Algorithm 1 (docs/FIPS.md). The
  compiled-code gate gains seven AES-GCM probes, the loops' back edges
  excused as counter loops, one each: 41 probes on x86-64 alone, 85 there,
  217 gating probe/target checks (docs/CONSTANT_TIME.md, "AES-GCM on
  x86-64").
- **RSA on x86-64 without AVX-512 IFMA: about 1.8 times faster, and now
  ahead of Graviola at 2048 and 3072 bits.** The MULX/ADCX/ADOX backend
  (`ic-rsa/src/uint/x86.rs`) was the interleaved kernel, two passes a row
  through memory, with squaring done as multiplication. Now: at 16 words,
  the primes of RSA-2048, a straight-line product and square with a zero
  register for closing each step's carry chains; at the other multiples of
  eight, the product or square in full and then the reduction, both from
  blocks of eight words kept in r8-r15, each step eight `mulx` on two
  `adcx`/`adox` chains that end inside it; a square of its own, each cross
  product once; no clearing of the scratch, the first block writing and the
  rest adding; the final conditional subtraction in assembly by mask, where
  the `u128` borrows in Rust cost about 250 instructions a product; and the
  exponentiation's table read as an SSE2 masked scan, 636 instructions a
  window instead of 1,147. Callgrind counts 2.66 million instructions for a
  1024-bit exponentiation on this backend, against 3.22 million after the
  first rewrite step alone. The diagnosis that led here: each step is
  bound by the execution resources `mulx` and the additions share, not by
  a dependency, so what paid was fewer instructions per product; s2n-bignum
  (Graviola) has the same step shape and the same 136 `mulx` per 1024-bit
  square, and a 5-bit window or Karatsuba at 16 words did not pay by count.

  Measured with `RUSTFLAGS="--cfg ic_no_avx512" cargo run --release --
  graviola-rsa` (a new bench subcommand: RSA at 2048, 3072 and 4096 bits),
  master's binary and this one alternated, three rounds, on a Zen 5 that
  other jobs held near full load; IronCrypto's rate over Graviola's within
  each run:

  | | master | this change |
  |---|---|---|
  | RSA-2048 sign | 0.56-0.69 | 1.08-1.28 |
  | RSA-2048 verify | 0.67-0.69 | 1.04-1.42 |
  | RSA-3072 sign | 1.61-1.84 | 2.45-3.03 |
  | RSA-3072 verify | 1.70-1.92 | 2.79-3.49 |
  | RSA-4096 sign | 0.65-0.71 | 1.02-1.11 |
  | RSA-4096 verify | 1.68-2.00 | 2.59-3.45 |

  IronCrypto's own RSA-2048 signature went from 612-681 us to 314-397 us
  in the same runs. Earlier rounds on the branch put RSA-4096 signing at
  0.95 to 1.07: that row is parity, not a lead. At 32 words Graviola uses
  one level of Karatsuba (408 `mulx` per square against 528 here), which
  the leaner subtraction and table read here roughly offset. The default
  build, with IFMA, is unchanged within the noise: its exponentiation does
  not use these kernels, and its few single products do, faster.

### Changed

- **`scripts/test-old-cpus.sh` runs every test binary under QEMU on emulated
  older x86-64 CPUs** (Nehalem through Haswell and Broadwell, and `max` with
  AES-NI, PCLMULQDQ, SHA-NI, VAES, AVX2, BMI2 and ADX removed one at a time).
  An ungated AVX2, BMI2, ADX, SHA-NI, AES-NI or PCLMULQDQ path raises SIGILL on
  a model without the feature, so a run with no SIGILL shows no such path was
  reached there. Not part of `check.sh`; documented in docs/CI.md. AVX-512 is
  not covered, because QEMU's TCG does not implement it.
- **Assembly review follow-ups.** The generators for the P-256, P-384 and
  IFMA kernels now refuse to emit a kernel that reads a slot before a step
  writes it, and emit the output slots as named constants that the wrappers
  use in place of literal indices. The MULX/ADX point and field probes that
  were safe functions are `unsafe`, as their callers require, as are the
  AVX2 and IFMA probe wrappers, the RSA forced-ADX switch and the IFMA
  select helpers, which no longer make a capability token. The AVX2 table
  scan is bounded at compile time. The IFMA `# Safety` text states
  what each kernel reads and writes. Two reviewer tests are adopted, for the
  RSA x86 final subtraction and for IFMA products near the top of their range.
  Doc comments on the GCM and RSA kernels are corrected. Generated kernels
  change only where those texts or constants changed; no speed claim.

- **Every multi-instruction `asm!` block in `ic-ec` starts on a 64-byte
  boundary**, through the generators for the generated kernels, as RSA's do.
  Layout hygiene, not a speed claim: ten alternating rounds in two code
  layouts, with and without AVX-512, showed no change beyond the spread,
  which is wide on both sides -- Graviola's own times move 10 to 30 percent
  between builds of unchanged source. Tests, the compiled-code gate and
  check.sh pass unchanged.

- **The ARMv8 probe wrappers now run, under QEMU.** `scripts/test-aarch64.sh`
  builds the backends with `ct-probes` and executes the AES, PMULL GHASH,
  SHA-256 and SHA-512 probe wrappers against FIPS 197 C.3 and the portable
  backends; before, `ct-audit` only read them and nothing ran them. The script
  also finds `qemu-aarch64` or `qemu-aarch64-static` on `PATH` or in
  `~/.local/bin` (docs/CI.md).
- **`scripts/advisories.sh` gates on `cargo audit`'s findings.** When
  `cargo audit` is installed it now fails the check on a vulnerability in a
  crate the build compiles, naming the advisory, crate, version and fixed
  version; it was previously printed and ignored. A database that cannot be
  fetched is still a warning, so the check runs offline. A vulnerability
  against a crate only `Cargo.lock` lists is printed as a warning.

- **AArch64 is a gated target of the compiled-code check.**
  `scripts/check-ct.py` builds the harness for `aarch64-unknown-linux-gnu`
  (`rustup target add aarch64-unknown-linux-gnu`; a missing target fails, as
  for the other four) and reads seven aarch64-only probes of the ARMv8
  backends: AES-256 one block each way and a batch of four, each after the
  key load and the decryption one through its `AESIMC` key derivation; the
  `PMULL` GHASH multiply and eight-block absorb; SHA-256 and SHA-512
  compression. aarch64 runs the forty-four shared probes too: 51 there,
  294 gating probe/target checks when this landed (302 now; docs/CONSTANT_TIME.md). Every control transfer but `ret` fails on
  AArch64 unless excused; one rule, the x86-64 counter-loop rule's shape,
  excuses a `cbz`/`cbnz` or a `b.<cond>` fed by `subs`/`adds`/`cmp`/`cmn`
  with an immediate (or `cmp` against a register the loop never writes) on a
  counter the loop changes only by immediates, in a loop of known
  instructions, in three probes with ceilings of one, one and two. A branch
  on a state word fails the SHA-256 and `PMULL` probes, one on a message
  byte inside the SHA-256 block loop fails, and a third SHA-512 loop fails
  its ceiling (docs/CONSTANT_TIME.md, "The ARMv8 backends"). The backends
  compile without `std` under `ic-cipher`'s and `ic-hash`'s `ct-probes`
  feature (new on `ic-hash`), for the harness only; the library still
  selects them only with `std` and run-time detection. Still unmeasured
  and never run on ARM hardware.
- **P-256's and P-384's IFMA kernels are in the compiled-code gate**:
  eighteen x86-64-only probes, the fourteen kernels (`ct_p256_ifma_double`
  .. `ct_p384_ifma_to_fp4`), the secret digit's window read on each curve
  (`ct_p256_ifma_select`, `ct_p384_ifma_select`) and the reduction of a
  converted coordinate below p (`ct_p256_ifma_from_limbs`,
  `ct_p384_ifma_from_limbs`). The kernels and the reductions are
  straight-line; each window read has one counter loop, over its sixteen
  entries, excused with a ceiling of one. A branch on the digit fails both
  window probes, and so does a ceiling of zero. 55 probes on x86-64 alone,
  99 there, 231 gating probe/target checks. Valgrind cannot run AVX-512, so
  the gate is the only tool that reads this path (docs/CONSTANT_TIME.md,
  "P-256 and P-384 on AVX-512 IFMA"). `scripts/check-ct.py` now builds
  under `CARGO_TARGET_DIR` when it is set, and `scripts/check.sh`'s MSRV
  build goes beside it, rather than into the worktree; the script's own
  build tests clear it, since they place the build under a temporary root.
- **The ontology reports `hardware-accelerated` on AArch64** when the
  `aarch64-crypto` feature is on and the CPU has `aes` and `pmull`, because
  AES-GCM then runs on both halves in hardware; `recommend` follows it.
  Without the feature an ARM build is portable and reported as such, as
  before. `ic-core` gains `cpu::has_armv8_aes` and `cpu::has_ghash_pmull`,
  and an `aarch64-crypto` feature that `ic-cipher`'s turns on, so the
  ontology and the cipher dispatch on the same predicates.
- **RSA's whole AVX-512 IFMA exponentiation is in the compiled-code gate**,
  at 1024 bits (`ct_rsa_ifma_pow_1024`, each of RSA-2048's CRT
  exponentiations) and 2048 bits (`ct_rsa_ifma_pow_2048`), with no rule
  added or widened: every branch in it is a loop's own counter, and the
  ceilings, 9 and 12 counter loops and one `memset` each, were read branch
  by branch. Valgrind cannot run AVX-512, so this is the only tool that
  reads it. `ic_rsa::uint::ifma` is now one copy of the exponentiation per
  width, chosen once by the modulus's width, with fixed-size arrays; the
  window loop runs the kernel inlined and everything else calls one
  out-of-line copy per width; `R'^2` is two products instead of 32 to 64
  modular doublings; the top window is handled like the others, from a
  masked copy of the exponent; nothing is copied between arrays. The rest
  keeps the compiler from spilling the loop counters around a kernel that
  holds twelve registers: `MASK` comes from memory, the kernel writes the
  shifted words of `a` itself, the table read's masks are made in SSE2
  registers (docs/CONSTANT_TIME.md, "The IFMA exponentiation"). Results
  are unchanged; the tests compare every width with the portable path, now
  also for 0- and 2-bit and zero exponents, in-place products and the
  radix conversions. A branch on an exponent digit fails both probes, as
  does one loop more than a ceiling. 36 probes on x86-64 alone, 80 there,
  212 gating probe/target checks. Cost: `ic-rsa`'s `.text` grows by 18 KB
  (79 to 98 KB, x86-64, LTO off). RSA-2048 against Graviola in the same
  process, old and new builds alternated five times under load: signing
  went from a median 0.71 to 0.83 of Graviola's time per run to 0.61 to
  0.70, verification from 0.68 to 0.81 to 0.47 to 0.60.

- **RSA key generation draws each Miller-Rabin base at random**, as FIPS
  186-5 B.3.1 specifies, from the generator's own RNG. The bases were the
  first eight primes, fixed. Wycheproof's primality vectors include twenty
  composites built to pass that set; they are now refused, and every one of
  the 303 cases that can be checked agrees with its label, where 0.3.0 listed
  those twenty as known failures. The error bound is 4^-8 for any composite.
  Key generation's candidates come from the DRBG, not from an adversary, so
  the fixed bases were not an attacker-reachable weakness. Generated keys
  change: the RNG is consumed differently. Rounds stay at 8; FIPS 186-5 Table
  B.1 was not checked against the standard, so no lower count is taken.
  `ic_rsa::key::probable_prime_be`, hidden and test-only, now takes an RNG.

- **The compiled-code gate reads loops on x86-64, and RSA's products are
  back in it.** `scripts/check-ct.py` gains an x86-64 rule that builds each
  body's control-flow graph, finds its natural loops by dominators, and
  excuses a conditional branch only where it exits or closes a loop and its
  condition is a counter that the loop changes only by constants: `jrcxz`,
  or flags from `inc`/`dec`/`add $imm`/`sub $imm`, `cmp $imm`, `test`, or
  `cmp` against a register the loop never writes. With it, a `jmp` to a
  local label and a `memset` of a constant length on the stack. The rule
  applies only in the probes `X86_EXCUSE_CEILINGS` names, each with a
  ceiling per rule, the count read finding by finding. Three probes come
  back under it: `ct_rsa_adx_mont_mul_2048`, `ct_rsa_ifma_amm_2048` and
  `ct_rsa_cios_2048`. The IFMA product had no tool covering it; Valgrind
  cannot run AVX-512. 34 probes on x86-64 alone, 78 there, 210 gating
  probe/target checks. A branch on a limb inserted into the IFMA product,
  in Rust or in its assembly, into CIOS, or into the MULX/ADX kernel's
  assembly, fails the gate; so does one loop more than a ceiling. Not
  covered then: the IFMA exponentiation as a whole, which dispatched on
  the width for every product; see the entry above.
- **ic-rsa:** `Ctx::amm` reads the width once, before the IFMA kernel,
  instead of after it, where the kernel's pointer into the context made
  every read a reload. The same value; the probe needs it to fold. Under
  `ct-probes` without `std` the MULX/ADX and IFMA kernels compile, for the
  probe build to read, and nothing selects them.
- **ic-ec:** `Fe::mul` and `Fe::square` are `carry_reduce` over two new
  inlined functions, `mul_columns` and `square_columns`, the same arithmetic
  split where a proof can name it. Their 19, 38 and 2 scalings, `field::m`,
  and P-256's `mac` product are `wrapping_mul`: none can wrap for the inputs
  they take and the instruction is the same, but a checked product reaches
  the SMT solvers mis-encoded. In a debug build, a limb out of range now wraps
  in the scaling instead of panicking, as a release build always did. The
  split moves LLVM's inlining (the field's `mul` and `square` now inline into
  the inversion chains); Ed25519 signing and verification on the portable
  field (`--cfg ic_ec_portable`, x86-64, old and new builds alternated) are
  at parity. P-256's `mac` change reorders the aarch64 code of `mul` and
  `square` with the same instruction count; not measured on aarch64.

### Added

- **Kani proofs of P-256's Montgomery reduction and of Curve25519's
  multiplication column sums** (docs/PROOFS.md). `ic-ec` proves `mac`,
  `mont_step`, `montgomery_low`, `finish` and `reduce` as function contracts,
  each over the proved contracts of what it calls: `reduce(t)` is
  `t 2^-256 mod p`, canonical, for every `t` with upper half below `p`, and a
  product of two residues is proved to be such a `t`. On Curve25519 the column
  sums of `mul` and `square` are proved equal to the schoolbook as the code
  writes it, the calls proved to stay in `carry_reduce`'s domain, and
  `carry_reduce` is now a contract too. Not proved at the time of this entry: P-256's schoolbook
  products, which did not finish on the solvers tried (since proved, see the
  P-256 entry above), and the associativity
  step from `a_i (19 b_j)` to `19 a_i b_j`. Several proofs need Bitwuzla on
  `PATH`, and `scripts/kani.sh` now passes `-Z function-contracts -Z
  stubbing`.
- **CBMC 6.11 encodes a checked multiplication wrongly on its SMT path**
  (Bitwuzla, Z3, cvc5): result and overflow flag are swapped. Found as a false
  overflow report; recorded in docs/PROOFS.md. The SAT path is unaffected.

## 0.3.0

A breaking release: the changes under **Breaking** change signatures every
caller of a hash function uses. **It is also a security release** for
ChaCha20 on AVX2 CPUs; see **Security**.

### Breaking

- **Hashes, XOFs and MACs refuse in the error state.** They were the gate's
  stated limit: `Digest::finalize` had no error to return, so a hash went on
  working after the module had failed. Now every interface that produces
  output returns a `Result` and refuses with `ModuleErrorState`:
  `Digest::finalize` and `digest`; `Xof::finalize_xof`; SHAKE's `xof` and
  `XofReader::read`; cSHAKE's `finalize_xof` and `xof`; TupleHash's and
  ParallelHash's `finalize`, `hash` and `hash_xof`; BLAKE3's `finalize`,
  `hash`, `keyed_hash`, `derive_key` and `Blake3Reader::fill`;
  `Mac::finalize`; KMAC's `finalize`, `finalize_xof`, `mac` and `mac_xof`;
  and ML-KEM's `keygen_deterministic` and `encapsulate_deterministic`.
  BLAKE2's already returned one and now also refuses. Creating a hasher and
  `update` are unchanged.

  To migrate, add `?` where the output is used:
  `let d = Sha256::digest(data)?;`.

  The primitives call one another through `ic_core::traits::internal`, a
  hidden module holding the old infallible traits; each primitive refuses at
  its own entry instead. It is not API and not covered by semver.
  `crates/ironcrypto/tests/error_state.rs` no longer exempts hashes: every
  implemented algorithm must be shown refusing.
- **ParallelHash refuses a zero block size** with `InvalidParameter`. It
  used to panic, on a caller's input.

### Added

- **Wycheproof's primality cases** run against RSA key generation's
  Miller-Rabin test, through a hidden test-only `ic_rsa::key::probable_prime_be`:
  283 of 317 agree with their label, 14 signed values are skipped and counted,
  and 20 composites that the fixed bases accept are listed by tcId as known
  failures, since key generation's candidates come from the DRBG.
- **Prepared ML-KEM keys**, for every parameter set:
  `PreparedEncapsulationKey` and `PreparedDecapsulationKey` in
  `ic_mlkem::{kem512, kem, kem1024}`, aliased at the crate root as
  `MlKem768PreparedEncapsulationKey` and so on. `new` takes the key bytes
  once: the encapsulation key gets FIPS 203's modulus check (an invalid key
  is refused there, with `MalformedEncoding`), and the decapsulation key the
  hash check; both then hold `H(ek)`, `t` and the expanded matrix `A^T`, so
  `encapsulate`, `encapsulate_deterministic` and `decapsulate` do only the
  per-message work. The output is byte for byte the unprepared functions',
  which tests hold them to over random keys and messages on both the
  lane-scheduled and the streaming form, and through the ACVP encapsulation
  vectors and Wycheproof ML-KEM, every modulus-overflow key included. No
  allocation: about 6 KiB (encapsulation) and 7.5 KiB (decapsulation) for
  ML-KEM-768, up to 12 KiB for ML-KEM-1024. The decapsulation key wipes `s`
  and `z` on drop. Everything refuses in the error state, constructors
  included.

- **`crypto_seal` refuses a nonce the agent supplies** unless it also sets
  `protocol_nonce: true`. Omitting the nonce, which draws one that is never
  reused, is the path an agent should take; passing its own now has to be
  said on purpose. AGENTS.md and `ic_ontology::RULES` say so.
- **Every test suite Graviola runs, run here.** NIST CAVP's SHA-2, SHA-3,
  SHAKE and HMAC response files in full, Monte chains included, and
  Wycheproof's ML-KEM (all three parameter sets, where Graviola runs one),
  ECDSA in P1363 form and under other hashes, and AES-GMAC: about 12,000
  cases from `scripts/gen_coverage_vectors.py`, every source pinned by
  SHA-256, run by `ironcrypto/tests/coverage_vectors.rs`. All pass.
- **`bench -- graviola`**, a per-operation comparison with Graviola 0.4.1.
- **The P-256 compiled-code probes gate on the 32-bit targets too.** They
  were built and reported there, not gated. Cortex-M0's `__aeabi_lmul` is
  now disassembled from the toolchain's `compiler_builtins` and checked like
  a probe (it is branch-free), and the Montgomery loop's counter branches and
  RISC-V's constant `memset` are excused by rules about the surrounding
  instructions, each capped at the number that was read; a branch on a
  value, a `memset` of a computed length, or one more loop fails. Turning the
  constant-time select into a branch failed all four targets. `check-ct.py`
  needs `rustup component add llvm-tools` for the M0 check, and fails
  without it.
- **A build with only the FIPS-approved algorithms**, `--cfg ic_approved_only`
  in `RUSTFLAGS` and `RUSTDOCFLAGS`. Approved mode used to refuse a
  non-approved algorithm only through `ic_fips::check` and `guarded`; a direct
  call went through. In this build the twenty-one algorithms approved mode
  does not permit are not compiled, so a call to one does not compile:
  ChaCha20-Poly1305 and its relatives, AES-GCM-SIV, Shamir sharing, BLAKE2 and
  BLAKE3, Argon2, scrypt, bcrypt, yescrypt, passphrase sealing,
  `ic_kdf::password`, X25519, Ed25519, hashing to P-256, the OPRF, OPAQUE and
  HPKE. Their ontology entries report `excluded`, `recommend` answers every
  policy as a FIPS one, the CAST table drops to 64 with its own integrity tag,
  the module comes up in approved mode and refuses to leave it, and
  `ic_fips::check` gives the reason as `NotApprovedInFipsMode`. Every
  operation that can refuse does so until `ic_fips::initialize` has passed
  the self-tests, so a direct call can no longer run untested. An Ed25519 key,
  which arrives as data, is refused at run time by `ic_sig` and `ic_rustls`,
  whose provider offers only AES-GCM, P-256 and P-384, ECDSA and RSA. A cfg
  rather than a Cargo feature: removing API is not additive, and a feature any
  dependency enabled would strip the algorithms from every crate in the graph.
  Three `compile_fail` examples in the `ironcrypto` documentation show the
  absence, and `scripts/approved-only.sh` builds and tests this configuration
  in the local gate and in CI. It does not make the module validated.
- **OPAQUE (RFC 9807)**, as `ic_hpke::opaque`: password authentication in
  which the server never sees the password, and a stolen database cannot be
  attacked without also the server's key. OPAQUE-3DH over P-256 with HKDF,
  HMAC and SHA-256, the second of RFC 9807's recommended configurations,
  with Argon2id or scrypt as the key stretching function. Registration,
  the three-message login with its session key and export key, and fake
  records so that unknown identifiers cannot be told from known ones.
  Every message and key matches RFC 9807's P-256 vectors, C.1.5, C.1.6
  and the fake-record C.2.3; every byte of every message changed in turn
  makes the login fail.
- **Oblivious pseudorandom functions (RFC 9497)**, as `ic_ec::oprf`, with
  the P256-SHA256 suite, in all three modes: the base OPRF, the verifiable
  VOPRF, whose server proves which key it used, and the partially
  oblivious POPRF, which binds a public `info` -- how a password-hardening
  service tweaks its key per user or per epoch. Batching, with the
  batched proof. Elements are validated on receipt.
- **Hashing to P-256 (RFC 9380)**, as `ic_ec::hash_to_curve`:
  `expand_message_xmd` with SHA-256 and `P256_XMD:SHA-256_SSWU_RO_`, in
  constant time, since the input is usually a password. Both are checked
  against every P-256 vector in RFC 9380 appendices J.1.1 and K.1 and RFC
  9497 appendix A.3, stage by stage, and six ways of getting them wrong
  each fail.
- **scrypt (RFC 7914)**, as `ic_kdf::scrypt`, with PHC strings in
  `ic_kdf::scrypt::phc` in the form the RustCrypto `scrypt` crate writes.
  The IETF's password-storage guidance recommends it where Argon2 is not
  available; it is also what PBES2-scrypt keys, many wallets and yescrypt
  use. Checked against all four of RFC 7914's vectors -- the 1 GiB one in
  a release build -- eight of OpenSSL's, and the RustCrypto crate's PHC
  strings both ways. Its memory access depends on the password, by
  design, as Argon2d's does; the ontology says so.
- **bcrypt and yescrypt verification**, as `ic_kdf::bcrypt` and
  `ic_kdf::yescrypt`, for moving stored hashes to Argon2id: check the
  password at the next login, then rehash. Neither makes new hashes.
  bcrypt takes `$2a$`, `$2b$` and `$2y$` and refuses `$2x$`; yescrypt
  takes `$y$` in the default, WORM and classic flavors with `p` and `t`,
  and `$7$`, which is what libxcrypt writes for current Debian, Ubuntu
  and Fedora. Both refuse a stored hash that would cost too much before
  doing any work: bcrypt above cost 16, yescrypt above 4 GiB or eight
  passes through it. Their table lookups depend on the password, by
  design; the ontology marks both verify-only and says why. Checked
  against 51 verdicts of pyca/bcrypt and 34 of libxcrypt.
- **`ic_kdf::password`**, one door for stored hashes of any of those
  formats: `verify` reads the prefix, checks the password with the module
  that owns the format, and says whether to replace it with Argon2id at
  the caller's parameters; `verify_and_upgrade` also returns the new PHC
  string. An Argon2 hash is replaced when it falls short of the
  parameters; scrypt, bcrypt and yescrypt hashes always are.
- **`needs_rehash`** for Argon2 and scrypt PHC strings: whether a stored
  hash falls short of current parameters and should be made again after
  the next successful login, which is how NIST SP 800-63B-4 and the IETF
  guidance ask for costs to rise over time. The Argon2 form can also
  require a given `keyid`, so a rotated pepper reaches every stored hash.
- **Everything the `argon2` crate offers, in `ic_kdf::argon2`.** Version 1.0
  beside 1.3, so hashes made before RFC 9106 verify (`argon2_versioned`);
  Argon2 over memory the caller provides, for targets with no allocator
  (`argon2_with_memory`, `fill_memory`, the public `Block`);
  `Argon2Params::DEFAULT` (19 MiB, t=2, p=1) and `block_count`; and PHC
  strings in `ic_kdf::argon2::phc` -- `hash_password` under a drawn salt,
  `verify_password` in constant time, a secret and its `keyid`, associated
  `data`, and `verify_password_bounded` for a hash from elsewhere, since a
  hash's parameters decide what verifying it costs. Lanes run on threads
  under `std`, the compression function uses AVX2 where the CPU has it, and
  the arena is allocated as pages the operating system zeroes lazily.
  Against argon2 0.6.0 with its `parallel` and `zeroize` features, on one
  x86-64 machine: 19 MiB over two passes, 10.6 ms against 12.2; 64 MiB over
  three passes and four lanes, 34 ms against 31; 256 MiB over one pass and
  four lanes, 86 ms against 65 -- where this was 130 before. Checked
  against libargon2 at both versions, libsodium's PHC strings, and
  argon2 0.6.0's outputs. Two behaviours differ from it on
  purpose: a PHC string with no `v=` field is read as version 1.0, as
  libargon2 reads it, and parsing accepts only the canonical form. A
  failed allocation for the memory is now an error rather than an abort,
  since a stored hash chooses its size.
- **XChaCha20-Poly1305**, as `ic_cipher::XChaCha20Poly1305`: ChaCha20-Poly1305
  with a 192-bit nonce, long enough to draw at random for every message, so
  nothing has to keep a counter. `seal_with_random_nonce` draws the nonce and
  returns it. It is the construction libsodium, Go and Tink implement, from
  draft-irtf-cfrg-xchacha-03, an Internet-Draft that expired without becoming
  an RFC. Checked against the draft's HChaCha20, XChaCha20 and AEAD vectors
  and all 315 of Project Wycheproof's cases. Not FIPS-approved, and refused in
  approved mode. Also through `ic seal`, `ic open` and their MCP tools.
- **Passphrase sealing**, as `ic_kdf::passphrase`: a secret at rest under
  a passphrase, such as a CA's signing key, in one call each way. Argon2id
  derives the key and XChaCha20-Poly1305 seals, in a versioned container
  whose header -- parameters, salt, nonce -- is authenticated. Both sides
  refuse Argon2 parameters under a floor of 19 MiB over two passes, and
  `open` refuses parameters past a ceiling before deriving anything, so a
  hostile container cannot force an unbounded allocation. A second
  implementation over libsodium and the Argon2 reference code sealed the
  test containers. Not FIPS-approved. Asked for by AgentMesh, so that it
  does not compose its own.
- **URI alternative names in issued certificates**, as
  `SubjectAltName::Uri`: an absolute URI, such as a SPIFFE ID or an agent
  handle, written as given. Asked for by AgentMesh, which names each agent
  by one.
- **PKCS#10 certification requests**, written by `ic_pkix::csr`: the key
  holder's half of asking a CA for a certificate, signed through any signer
  as certificates are. Reading a request is the CA's side and is not here.
  Both the request and a certificate with a URI name are checked byte for
  byte against OpenSSL's.
- **BLAKE2s (RFC 7693) and BLAKE3**, as `ic_hash::Blake2s` and
  `ic_hash::Blake3`. BLAKE2s is BLAKE2b's 32-bit sibling, which WireGuard
  and Noise use. BLAKE3 offers a hash, a keyed hash, a key derivation
  function and an extendable output; this is the portable serial form,
  the same tree as the SIMD implementations without their speed on large
  inputs. Checked against the BLAKE2 team's 256 keyed BLAKE2s vectors,
  RFC 7693's BLAKE2s vector and its Appendix E self-test -- now also run
  for BLAKE2b -- and the BLAKE3 team's vectors: 35 input lengths to
  100 KiB in all three modes, to 131 bytes of output.

### Security

- **ChaCha20 could reuse keystream on AVX2 CPUs, in every release before
  0.3.0** (0.1.0 to 0.2.24; this entry first said 0.2.7 to 0.2.24).
  The guard before the eight-block path added the counter and the block
  count in 64 bits and checked for overflow, which cannot happen, so a call
  whose blocks ran past counter `2^32 - 1` wrapped to 0 and reused
  keystream, where the portable path stopped with `CounterExhausted`
  partway through. Two ways in: `chacha20_xor` called with at least 512
  bytes and a starting counter close enough to the top that the data's
  blocks pass `2^32 - 1`; and a single
  ChaCha20-Poly1305 or XChaCha20-Poly1305 message over 256 GiB, whose
  wrap reaches block 0, the keystream the Poly1305 one-time key is taken
  from. QUIC header protection masks five bytes and never reached the
  eight-block path. Every path now refuses such a message whole, before
  writing anything; `the_counter_is_refused_before_it_wraps` checks each
  backend, and fails with the old guard restored. Found while vectorising
  ChaCha20 further.
- **Ed25519 signing no longer branches on whether a secret scalar is at
  least L.** `scalar::conditional_subtract_l` was branch-free in source, and
  under LTO rustc 1.99 compiled its masked merge to a `js` on the borrow:
  nine jumps per signature on the nonce and on S, found by the Valgrind
  harness. The borrow and the mask now pass through barriers, and the
  reduction and `mul_add` are written straight-line; Valgrind reports 0.
  Two compiled-code probes, `ct_ed25519_reduce_wide` and
  `ct_ed25519_mul_add`, hold this on all four gated targets, and fail on all
  four with the barriers removed. One new, narrow rule excuses Cortex-M0's
  jumps over literal pools in those two probes, with a ceiling.

### Changed

- **The constant-time gate covers P-256's field and scalar arithmetic.**
  Sixteen compiled-code probes check the operations hashing to the curve
  and the OPRF apply to password- and key-derived values; the checker now
  follows calls into bodies it can read instead of rejecting them. They
  gate on x86-64, where they have no branch or call. On 32-bit targets
  they are reported, not gated: what remains there is the Montgomery
  loop's counter, a fixed-size `memset` and M0's runtime multiply, each
  read and recorded in `docs/CONSTANT_TIME.md`. Byte-to-limb conversion
  now works in whole words, which removed the last branch on x86-64 and
  a variable-shift branch on 32-bit RISC-V. `ic timing` gained
  `hash-to-curve`, `oprf-evaluate`, `blake2s-keyed` and `blake3-keyed`.
- **Ontology entries for Blowfish, the Salsa20/8 core and HChaCha20**,
  each `excluded` as a primitive of its own: they are implemented only
  inside bcrypt, scrypt and yescrypt, and XChaCha20-Poly1305, which now
  name them as what they are built on.
- **scrypt's password-dependent memory access is a serious constraint**,
  as bcrypt's and yescrypt's are, not an advisory one: an agent choosing
  scrypt must say so.
- **bcrypt wipes its key schedule's running block** after use, as it
  already wiped the schedule itself.
- **The frameworks knowledgebase follows the new work.** CWE-916,
  password hashes with too little computational effort, is a new control,
  met by `needs_rehash` and `ic_kdf::password`. ATT&CK T1110, brute force,
  now names scrypt and OPAQUE, whose stolen database cannot be attacked
  offline without the server's key. CWE-208's evidence describes the new
  timing targets and the P-256 compiled-code probes, and why bcrypt, scrypt
  and yescrypt stand outside both.
- **`ic lint` no longer reports scrypt's single PBKDF2 pass.** The
  iteration check skipped nothing, so ic-kdf's crate-private
  `pbkdf2::derive`, which scrypt and yescrypt run once by definition, was
  reported as a password hashed at one iteration. Callers cannot reach that
  form; the public `pbkdf2` at one iteration is still reported. A zeroed
  buffer bound to a key's name is no longer reported in widths other than
  bytes either, as `let mut key_words = [0u32; 8];`.
- **Ed25519 verification is strict.** It now refuses a public key or a
  signature R of small order, and a non-canonical encoding of either, as
  ed25519-dalek's `verify_strict` and libsodium do. RFC 8032's cofactorless
  equation alone accepts a signature under the identity key for any
  message, and this accepted an encoding whose y field is p or more, which
  section 5.1.3 says must not decode. No key or signature a correct signer
  makes is affected. The degenerate encodings are derived from the curve
  equation and checked against libsodium. Reported by the TUNDRA session.
- **A dead-code warning on Rust 1.90 is gone**: an associated constant
  nothing read. A dependent that denies warnings can now build this.
  Reported by the TUNDRA session.
- **PBKDF2 is about 1.7 times faster.** It keyed its MAC again on every
  iteration; it now keys it once and clones it, which for HMAC removes two of
  the four compressions each iteration took. PBKDF2 applies one PRF under one
  key, so the output is unchanged: the test that rebuilds the XOR chain from
  HMAC directly, and Project Wycheproof's cases, hold it. HMAC-SHA-512 at
  600 000 iterations went from about 355 ms to about 200 ms on an x86-64
  machine, measured before and after a few minutes apart. Reported by the Lit
  project, which found ic-hash's SHA-512 faster than RustCrypto's and this
  PBKDF2 slower than theirs.

### Performance

- **ChaCha20-Poly1305 seals 4 MiB messages about three times faster on
  x86-64 with AVX-512, and is ahead of Graviola at every size.** Diagnosis
  first: `bench` gained a `graviola-chacha` mode that times the AEAD, the
  ChaCha20 keystream alone, Poly1305 alone and the two back to back, at 4
  MiB, 1 KiB and 64 B. Before, both halves ran at about 2-2.8 GB/s (the AVX2
  eight-block keystream and the scalar four-block Poly1305), so neither
  alone limited the AEAD; it made two passes. Changed:
  - ChaCha20 runs sixteen blocks at a time on AVX-512F
    (`chacha/zmm.rs`): one `asm!` block per 1 KiB, `vprold` for the
    rotations, the whole state in `zmm0`..`zmm15` with nothing spilled, two
    in-register transposes to block order. The AVX2 and portable paths take
    the tail and every other CPU.
  - Poly1305 runs four lanes of four blocks per step on AVX2
    (`chacha/poly_avx2.rs`): radix 2^26 in 64-bit lanes, multiplied by
    `r^4` each step and by `r^4, r^2, r^3, r` in the last, two interleaved
    carry chains, branch-free. Inputs of 128 bytes or more.
  - Tried and not kept, because neither cleared the noise: a single pass of
    16 KiB pieces in place of two passes (parity at 4 MiB and at 256 MiB),
    and a register transpose in place of the AVX2 keystream's
    store-and-gather (2.6-3.0 against 2.1-2.8 GB/s).

  Measured on a Ryzen 9 9900X (Zen 5) held at full load by other work: the
  master branch (54d992f) and this build alternated, 45 seconds apart, five
  rounds of `graviola-chacha` and three of `graviola`, Graviola 0.4.1 in
  every run. Best to worst, MiB/s, and IronCrypto over Graviola in the same
  run (`graviola-chacha` rounds):

  | seal | before | after | before / Graviola | after / Graviola |
  |---|---|---|---|---|
  | 4 MiB | 833-1080 | 2426-3523 | 0.81-1.53 | 2.54-3.68 |
  | 1 KiB | 646-895 | 1724-2229 | 0.89-1.21 | 2.07-2.65 |
  | 64 B | 129-168 | 147-166 | 0.93-1.36 | 1.07-1.47 |

  Keystream alone at 4 MiB went from 2072-2830 to 5345-8261 MiB/s and
  Poly1305 alone from 1899-2789 to 5297-6971. The three `graviola` rounds
  agree (after / Graviola 1.26-3.50 at 4 MiB, the low end one round in which
  a load spike took both libraries down). 64 B is unchanged, parity with
  the build before, and its lead over Graviola is inside the spread. On a CPU
  with AVX2 and no AVX-512 the keystream is unchanged and only Poly1305 is
  faster; that was not measured. Three compiled-code probes on x86-64
  (`ct_chacha20_zmm_group`, `ct_poly1305_avx2_step`,
  `ct_poly1305_avx2_finish`) hold the new kernels branch-free. Each kernel
  is compared with the one-block path at every length from 0 to 2100 (the
  keystream, unaligned, at six counters) or 0 to 600 and beyond (Poly1305,
  with the largest limbs and largest clamped `r`; the AEAD, sealed and
  opened); a wrong rotation, a wrong lane shuffle, a dropped carry and a
  wrong order of powers each fail them.

- **P-384 is about 1.5 times faster on x86-64, and its ECDH is level with
  Graviola.** On a Ryzen 9 9900X (Zen 5), `bench` with the new
  `graviola-p384` mode (P-384 ECDH, signing and verification for both
  libraries, also in `graviola`), the master branch before this work
  (9f7d64b) and this build run alternately, five rounds each, with Graviola
  0.4.1 in every run. Another workload held the machine near full load
  throughout, which raised every figure, Graviola's from about 80 to
  103-138 us for ECDH; so the table gives each range, best to worst, and the
  ratio to Graviola within the same run, which load moves less:

  | operation | before | after | Graviola | before / Graviola | after / Graviola |
  |---|---|---|---|---|---|
  | P-384 ECDH | 183-232 | 117-141 | 103-138 | 1.61-2.03 | 0.94-1.25 |
  | ECDSA P-384 sign | 76-88 | 46-58 | 125-155 | 0.56-0.68 | 0.30-0.42 |
  | ECDSA P-384 verify | 206-255 | 160-203 | 228-300 | 0.90-1.00 | 0.58-0.79 |

  ECDH is parity, not a lead: the ratio lands either side of one. It is
  also not quite like for like, in Graviola's favour: Graviola parses the
  peer's key and builds its window table outside the timed loop, where
  `EcdhP384::agree` decodes, validates and builds its window in every call.

  Where the time went, measured first: ECDH already ran the one-block
  MULX/ADX point formulas, 385 doublings and 77 additions; those were
  about 85 percent of it and inversion by Fermat about 10. Every field
  multiplication in them was CIOS generic in the modulus, 72 `mulx`, with
  squaring done as multiplication and each final correction copied through
  memory. Now (`scripts/gen_p384_x86_point.py`, regenerated): Montgomery
  reduction by P-384's shape, two `mulx` per word by constants instead of
  six; a squaring of its own, 21 `mulx` for the product where
  multiplication takes 36; corrections by masked addition in registers;
  and the doubling's small multiples folded into three fused `c*a - d*b`
  operations, eight additive steps where it had fifteen. A doubling went
  from 2,626 instructions to 2,426, near Graviola's; its multiplication is
  285 instructions and squaring 226, against s2n-bignum's 263 and 230. `Fp`
  multiplies and squares through the same blocks, and P-384's field
  inverts by Bernstein-Yang divsteps on 64-bit targets, 18 batches of 62
  for the 1111 steps their Theorem 11.2 requires at 384 bits: 2.4 us where
  the addition chain took 6.8 to 10.9, and the old windowed exponentiation
  about 20. 32-bit targets use the addition chain. The variable-base window
  and the generator table are read by the SSE2 scan P-256 uses. Signing and
  verification gain from the same field and the scan.

  Tested against the generic arithmetic: each field operation on every pair
  of 74 edge values, on sums and differences landing on 0, p - 1, p and
  p + 1, on a million random pairs, and on operands built so that every word
  of the reduction takes its rare carry; the divsteps against a branching
  transcription of the paper's definition. See `docs/FIPS.md`. Four new
  x86-64 compiled-code probes: the specialised squaring and the three
  divsteps inversions, P-256's two among them, whose 59-step batches and ten
  rounds are now written out too. The first run of the P-384 inversion probe
  found a branch the new code had introduced, and it was removed before
  landing; see `docs/CONSTANT_TIME.md`. P-256's inversion time is unchanged
  (1.09-1.50 us against 1.23-1.61 for the scalar ring, interleaved).

- **ML-KEM-768 encapsulation to a prepared key takes about half the time.**
  On a Ryzen 9 9900X (Zen 5), best of four runs of `bench graviola`, the
  builds before and after run alternately minutes apart, with Graviola
  0.4.1 alongside, in microseconds (spread across runs in brackets):

  | operation   | unprepared | prepared        | Graviola        |
  |-------------|------------|-----------------|-----------------|
  | encapsulate | 5.2 (5.2-6.2) | 2.6 (2.6-3.2) | 4.6 (4.6-5.5) |
  | decapsulate | 6.1 (6.1-6.7) | 4.4 (4.4-4.9) | 5.9 (5.9-6.3) |

  Graviola's encapsulation key holds `A^T` too, parsed once outside the
  loop; its `DecapKey` always does. The unprepared functions are unchanged
  (parity with the build before). The keygen row is relabelled, since
  IronCrypto's `keygen` runs the pairwise-consistency test and Graviola's
  `generate` does not, and a like-for-like row is added:
  `keygen_deterministic` from one 64-byte operating-system draw, 6.4 us
  against Graviola's 7.5.

- **AES-GCM on x86-64 runs as one fused pass.** `H` and its powers are
  computed once per key instead of once per call, and counter mode and GHASH
  are stitched: the previous group's ciphertext is multiplied in between the
  AES rounds of the next, with one reduction per group. Three kernels, chosen
  at run time: AES-NI with `PCLMULQDQ`, eight blocks at a time; `VAES` and
  `VPCLMULQDQ` on 256-bit registers, sixteen; and the same on 512-bit
  registers, thirty-two, where the CPU has AVX-512. Sealing with AES-256-GCM
  on a Ryzen 9 9900X (Zen 5), before and after, best of runs taken minutes
  apart, with Graviola 0.4.1 measured alongside:

  | message | before    | after      | Graviola   |
  |---------|-----------|------------|------------|
  | 4 MiB   | 5.4 GB/s  | 25.4 GB/s  | 17.4 GB/s  |
  | 1 KiB   | 3.3 GB/s  | 13.0 GB/s  | 10.0 GB/s  |
  | 64 B    | 0.58 GB/s | 1.15 GB/s  | 0.82 GB/s  |

  AES-128-GCM: 6.1 to 28.7 GB/s at 4 MiB, 3.7 to 17.0 at 1 KiB, 0.65 to
  1.57 at 64 bytes. The 512-bit loops are inline assembly, because their
  intrinsics need Rust 1.89 and the MSRV is 1.87. Every kernel is held to an
  independent byte-at-a-time GCM over the portable AES and GHASH at every
  length to 600 bytes and beyond, and the portable path, `no_std` builds and
  the failure behaviour of opening -- nothing released on a bad tag -- are
  unchanged.
- **ML-KEM is five to nine times faster on x86-64**, at every parameter
  set. Best of nine batches on a Ryzen 9 9900X (Zen 5), the old and new
  builds run alternately minutes apart, in microseconds:

  | | before | after | Graviola 0.4.1 |
  |---|---|---|---|
  | ML-KEM-768 keygen, no pairwise test | 27.5 | 6.0 | 7.6 |
  | ML-KEM-768 keygen, with it | 106 | 18.7 | -- |
  | ML-KEM-768 encapsulate | 40.4 | 5.4 | 4.6 |
  | ML-KEM-768 decapsulate | 46.8 | 6.1 | 5.8 |
  | ML-KEM-512 keygen / encapsulate / decapsulate | 18.6 / 25.9 / 30.6 | 4.0 / 4.1 / 4.2 | -- |
  | ML-KEM-1024 keygen / encapsulate / decapsulate | 45.8 / 72.0 / 72.5 | 8.3 / 7.9 / 8.7 | -- |

  `keygen` runs the FIPS 140-3 pairwise consistency test, an encapsulation
  and a decapsulation, and Graviola's does not; `keygen_deterministic` is
  the comparable row. Graviola's encapsulation key holds `A^T`, expanded
  once when the key is parsed, and its decapsulation neither expands the
  matrix nor checks `H(ek)`; this API takes key bytes and does all of it on
  every call. Graviola parsing the key on every call encapsulates in 8.7.
  Decapsulation landed either side of Graviola's across runs and is parity.

  Where the time went, and what replaced it:

  - Keccak was most of it. `ic-hash` gains a four-way Keccak-f[1600] -- four
    states in AVX2 registers, with AVX-512VL's rotate and three-input logic
    where present, emitted with `asm!` because their intrinsics postdate the
    1.87 MSRV -- as a hidden, internal type, `KeccakX4`. ML-KEM runs every
    Keccak call an operation makes through a lane scheduler, a queue per
    lane: in encapsulation `H(ek)` occupies one lane while the other three
    expand all of `A^T` in the same permutations, and decapsulation's hash
    check, `J(z || c)`, `A^T` and the re-encryption noise share one schedule.
  - The NTT, inverse NTT, base multiplication, reductions, compression, the
    12-bit decode, CBD for eta 2 and the SampleNTT rejection step have AVX2
    forms, each producing the portable code's integers coefficient for
    coefficient and compared exactly against it.
  - Portable gains, for every target: byte encoding and decoding eight
    coefficients at a time instead of a bit at a time, CBD a word at a time,
    the sponge squeezing whole lanes instead of a byte per loop trip, the
    scalar permutation compiled for BMI1/BMI2 where present, and the
    encapsulation key's modulus check as a test of every 12-bit field
    against `q`, the same predicate as FIPS 203's round trip.

  The vector paths need `std`, for runtime detection; `no_std` builds keep
  the streaming code, which never holds the matrix. Hosted x86-64 builds now
  hold `A^T` and the noise during an operation: peak stack for ML-KEM-768
  decapsulation went from 8.7 to 12.9 KiB, and for key generation with its
  pairwise test from 13.6 to 17.6 KiB.

  No result changes. The ACVP key-generation and encapsulation vectors for
  all three sets and the OpenSSL interoperability cases pass, and the
  lane-scheduled path is compared with the streaming one and the held-matrix
  reference, through the whole KEM, for every set.

- **X25519 and Ed25519 are faster than Graviola 0.4.1 on x86-64.** Two
  backends for GF(2^255 - 19), chosen at run time on the CPU's features alone,
  with the portable field as fallback and reference:
  - four 64-bit limbs on `MULX`/`ADCX`/`ADOX` (`ic-ec/src/fe64.rs`), with
    X25519's ladder step and each Edwards group operation one assembly
    block, and a constant-time Bernstein-Yang divstep inversion in place of
    Fermat's chain;
  - four field elements at once on AVX-512 IFMA (`ic-ec/src/f51x4.rs`):
    a doubling is one four-lane squaring and one four-lane multiplication,
    a mixed addition two multiplications, X25519's step three.

  Also: X25519's ladder chooses its doubling input by selection instead of
  swapping both points; signing runs its odd and even digits as two
  accumulators; one-shot verification decompresses the key and R with their
  exponentiations interleaved. Ryzen 9 9900X (Zen 5, IFMA), `bench/`'s
  `graviola` mode, master and this build alternated four rounds each, best
  and worst, the machine shared with other builds throughout:

  | | before | after | Graviola 0.4.1 |
  |---|---|---|---|
  | X25519 agreement | 22.0-23.7 us | 11.7-12.2 us | 13.2-13.6 us |
  | Ed25519 sign, cached key | 11.7-13.1 us | 4.6-4.8 us | 5.3-6.0 us |
  | Ed25519 verify, from bytes | 35.0-37.8 us | 17.3-17.6 us | 22.4-24.1 us |

  On a quieter run earlier the day, before: 21.6-21.9, 8.6-8.7 and
  27.6-28.4 us against Graviola's 12.8-12.9, 4.2 and 17.2. Every operation is
  compared with the portable field's (millions of random and edge-value
  field operations; every ladder against RFC 7748's 1,000-iteration vector;
  each assembly block against the formula it transcribes), and the whole
  suite also passes with both backends removed by `--cfg ic_ec_portable`.
  Thirteen x86-64 compiled-code probes hold the new secret-handling code to
  having no branch. `ic-ec` is `deny(unsafe_code)` rather than `forbid`,
  allowed in `fe64` and `f51x4` only. `ic_ec::curve25519_backend()` reports
  which backend runs, and `ic_core::cpu::has_bmi2_adx()` is new.

- **RSA-2048 signing is about five times faster, and verification about
  four.** The private exponentiation uses a fixed four-bit window, a quarter
  of the multiplications, with the multiplier read from its table by a
  masked scan of every entry. On x86-64, whole exponentiations at 1024, 1536
  and 2048 bits run on AVX-512 IFMA in radix 2^52, and single Montgomery
  products on `MULX`/`ADCX`/`ADOX` assembly, each chosen at run time with the
  portable path as fallback and reference; `ic_rsa::uint::backend_for` says
  which runs. `R^2` per key takes a few doublings and about ten squarings
  instead of 128 doublings a word. CRT and its verify-after-sign check are
  unchanged, and nothing branches on or indexes by the exponent. Against
  Graviola 0.4.1 (s2n-bignum) on an AMD Ryzen 9 9900X, `bench graviola`,
  best of several runs:

  | | before | after | Graviola |
  |---|---|---|---|
  | PKCS#1 v1.5 sign | 1290 us | 255 to 300 us | 345 us |
  | PSS sign | 1688 us | 265 to 300 us | 365 to 400 us |
  | PKCS#1 v1.5 verify | 33.0 us | 7.5 to 8.5 us | 9 to 10.5 us |

  The machine had other builds running throughout, and Graviola's own figures
  moved by a third between runs; under the heaviest load the margin on PKCS#1
  v1.5 signing narrowed to about 1.1 times. The before and after columns were
  taken minutes apart under the same load. The portable path, used on every
  other CPU, is about twice as fast as before from the window alone.
- **SHA-3 is about 10% faster** on x86-64 without an and-not instruction:
  Keccak-f holds six lanes complemented, so chi needs one NOT a plane instead
  of five. From 654 to about 690 MiB/s for SHA3-256 over 4 MiB, against
  Graviola's 690 to 735 -- within noise of parity rather than ahead.
- **A short HMAC-SHA256 is about 13% faster**: 265 to 230 ns for 200 bytes,
  measured A/B. `mac` runs its own one-pass path, issuing the outer pad's
  compression before the message so it overlaps the inner hash, and SHA-256
  writes its padding into the block buffer instead of a copy. At parity with
  Graviola, from 1.16 times slower.
- **P-256 is about three times faster, and on x86-64 at or ahead of
  Graviola.** Microseconds per operation on a Ryzen 9 9900X (Zen 5), best of
  four interleaved rounds of the master branch before this work and of this
  build, Graviola 0.4.1 measured in the same runs (its range across the two
  binaries in brackets):

  | operation | before | after | Graviola |
  |---|---|---|---|
  | P-256 ECDH | 68.4 | 24.8 | [25.7, 26.3] |
  | ECDSA P-256 sign | 28.0 | 7.5 | [7.8, 8.0] |
  | ECDSA P-256 verify | 81.9 | 26.8 | [30.0, 30.6] |
  | P-256 public key | 19.4 | 5.7 | -- |
  | P-384 ECDH | 233 | 135 | [80, 80] |
  | ECDSA P-384 sign | 98 | 50 | [86, 88] |
  | ECDSA P-384 verify | 276 | 145 | [154, 171] |

  ECDH and signing lead by three to six percent, which is within the noise
  of a shared machine: call them parity. Verification leads by more than
  ten. P-384 signing and verification lead too; P-384 ECDH remains
  slower: its field arithmetic here is generic in the modulus, where
  Graviola's is specialised to the prime.

  What changed: P-256's field reduction uses the prime's shape, in x86-64
  assembly (baseline `mul`/`adc`/`cmov`, and MULX/ADCX/ADOX where BMI2 and
  ADX are present, detected once) and in portable Rust on other 64-bit
  targets; on x86-64 with BMI2/ADX each point formula of P-256 and P-384 is
  one generated assembly block (`scripts/gen_p256_x86_point.py`,
  `scripts/gen_p384_x86_point.py`, `scripts/gen_mont_x86.py`). The generator
  table uses signed six-bit windows on P-256 (five on P-384, four on P-521)
  with affine entries and no doublings, read by a masked SSE2 or AVX2 scan;
  variable-base multiplication uses five-bit windows. Additions that cannot
  meet equal points skip the doubling the complete law computes, with the
  argument in the code and the edge scalars in the tests. P-256 inverts by
  Bernstein-Yang divsteps on 64-bit targets. Verification uses
  variable-time paths on its public inputs, reads the generator table by
  index, and checks `r` against the Jacobian x-coordinate without
  inverting. RFC 6979 keys each HMAC once.

  Nothing about what is computed changed: RFC 6979 signatures, every NIST,
  Wycheproof and ACVP vector, and the error-state gate are as before. `ic-ec`
  now denies `unsafe` instead of forbidding it, and allows it in the
  assembly modules alone. Every exponentiation is now a fixed four-bit
  window read by masked scan, so no inversion or square root branches on its
  exponent; Valgrind's secret-dependence harness had reported that branch in
  the ECDSA nonce inversion, and reports nothing in an inversion now. Ten
  x86-64 compiled-code probes cover the new assembly (`scripts/check-ct.py`),
  all passing; see `docs/CONSTANT_TIME.md`.

### Fixed

- **ML-KEM's 12-bit decode reduced modulo q with `%`**, on what is, in a
  decapsulation key, the secret vector. It is now a subtraction and a sign
  mask, and `scripts/check-ct.py` has probes for it and six other scalar
  ML-KEM helpers. Its first run found Cortex-M0 compiling the new mask
  into a branch; the barriers `compress` already uses removed it, and all
  twenty-six probes pass on all four targets.


## 0.2.24

### Added

- **Two error kinds for keys held elsewhere:** `ErrorKind::ProviderUnavailable`
  and `ErrorKind::ProviderRefused`. An implementation of `Signer` over a
  token, a TPM or a key service had no kind for "the device failed" or "the
  device said no" -- `Internal` means a bug in this library, and
  `InvalidParameter` blames the caller. The first is retryable and the
  second is not, which matters: retrying a refused PIN locks a token.
  Nothing in this library returns either. `ErrorKind` is `non_exhaustive`,
  so this breaks no caller. Found by IronKeys' PKCS#11 provider.
- **RSA-PSS signing is checked against NIST's values.** It was the one
  algorithm here with no outside vector, because a PSS signature is
  randomized. NIST's CAVP file `SigGenPSS_186-3.txt` publishes the salt, and
  its twenty signatures with a salt as long as the hash -- SHA-256 and
  SHA-384 at 3072 bits -- are now reproduced byte for byte through the
  public `sign`. Its other forty, made with salts of other lengths, are
  refused by the verifier, as a PSS this library does not have. No change
  to the code.
- **Certificate signatures PyCA made, as a test of `ic_sig::verify`.** 22
  self-signed certificates that IronPrivacyGuard generated to test code it
  has since replaced with this function: sixteen that verify, two whose key
  is not one for the algorithm the certificate names, and four RSA-PSS
  signatures with the wrong salt length or mask function. All are judged as
  they should be, with no change to the code.

## 0.2.23

### Added

- **The controls export has a named, kept shape.** `ic ontology controls
  --json` and its MCP tool now carry `"schema": "ironcrypto-controls/1"` and
  the IronCrypto `version` the mappings were read from. Within one schema
  number fields are only added. `docs/ONTOLOGY.md` lists them and what a
  reader must carry over to avoid overstating them, and a test fails if they
  change without the number changing. For tools that build compliance
  evidence from these mappings, IronEvidence first among them.

### Changed

- **`SoftwareSigner::from_pkcs8` uses much less stack for most keys.** Its
  loaders for each key family were inlined into one function, which then had
  the largest family's frame for every key: 16 KB on `thumbv7em-none-eabihf`
  whatever was being loaded, plus 10 KB more for ML-DSA. Each family now
  loads in a function of its own. Measured there at `opt-level = "s"`: about
  3 KB for an EC, Ed25519 or SLH-DSA key, down from 16; about 10 KB for
  ML-DSA, down from 26; and about 18 KB for RSA, up from 16, since RSA no
  longer shares a frame. No behaviour changed. Prompted by IronSocketLayer,
  which found the same effect in its own signer.

## 0.2.22

### Added

- **`ic rand <bytes>`, for what `openssl rand` is for.** The command was
  already there as `ic random`, hex only. It now answers to `rand` as well and
  writes `--hex` (the default) or `--base64`; OpenSSL's one-dash spellings,
  `-hex` and `-base64`, are taken too. `--json` names the encoding and carries
  the value under that name. The MCP tool `crypto_random` takes the same
  `encoding`. One to 1024 bytes, from the OS-seeded DRBG as before.

## 0.2.21

### Added

- **`ic_sig::SoftwareSigner`, a `Signer` for a private key held in memory.**
  `ic_core::sig::Signer` has been the interface for keys in an HSM, a TPM or
  a key service since 0.2.16, and nothing in this library implemented it.
  `SoftwareSigner::from_pkcs8` reads RSA, ECDSA over P-256, P-384 and P-521,
  Ed25519, ML-DSA and SLH-DSA keys and signs in the encodings `ic_sig::verify`
  accepts. The public half is always computed from the private one; a file
  whose stated public key, modulus, expanded key or root disagrees with it
  is refused. An ML-DSA key must carry its seed. HSS/LMS is not offered:
  this library verifies it and does not sign with it.
- **Checked against OpenSSL-made private keys**, one per algorithm, 21 in
  all: each is read, gives the public key OpenSSL derived byte for byte, and
  signs what `verify` accepts. Its Ed25519 and RSA PKCS#1 v1.5 signatures
  equal OpenSSL's, which is also the first outside value the RSA
  private-key operation with the CRT has been held to.

### Fixed

- **`ic_pkix::ecdsa_signature::max_der_len(132)` was 140, which is not a
  bound on anything.** The worst 132 bytes encode to 141, since 138 bytes of
  content take a three-byte header, and a real P-521 signature needs at most
  139. It returns 141 now and its documentation says which figure is which.
  Nothing overflowed: `to_der` checks its buffer. But a signer that compared
  its caller's buffer with 140 refused the 139-byte buffer that
  `SignatureAlgorithm::max_signature_len` says always suffices. The values
  for P-256 and P-384, 72 and 104, were right and are unchanged. Reported by
  IronSocketLayer.

## 0.2.20

### Security

- **Poly1305 computed a wrong tag, or stopped the process, for messages a
  peer can choose.** Every release from 0.2.5 to 0.2.19 is affected, in
  `Poly1305` and so in ChaCha20-Poly1305 wherever it is used: the AEAD, the
  `ic-rustls` TLS and QUIC suites, and HPKE with that cipher. The path that
  absorbs four blocks at once summed four products before reducing them, and
  the reduction kept its carries in 32 bits, which four products overflow.
  It takes a message of 64 bytes or more whose bytes are large. By a model
  of the old arithmetic over 2,000 random keys, a kilobyte of `0xff` bytes
  reaches it under about one key in twenty, 64 such bytes under about one in
  a thousand, and random data under none. ChaCha20-Poly1305 makes a new
  Poly1305 key for every nonce, so a peer who sends such messages gets
  there in a few dozen tries. What happens then depends on the build. With overflow checks on,
  which is how this workspace builds and how any debug build does, the
  process panics, and under `panic = "abort"` it ends: a peer who can send
  such a ciphertext to be opened can stop the process, before
  authentication and without the key. With overflow checks off, which is
  Cargo's default for a release build of a crate that depends on this one,
  the tag is computed wrong: the two ends of a connection still agree with
  each other, since both make the same mistake, but they disagree with every
  correct implementation on those messages. The carries are 64-bit now.
  Found by running Project Wycheproof's ChaCha20-Poly1305 cases; the test
  that should have caught it compared the two paths only on evenly spread
  bytes, and now compares them on the largest ones too.
  Advisory: [GHSA-xr22-8pqp-gwfh](https://github.com/nervosys/IronCrypto/security/advisories/GHSA-xr22-8pqp-gwfh).

### Added

- **HashSLH-DSA, the pre-hash interface of FIPS 205**, in `ic-slhdsa`:
  `hash_sign`, `hash_sign_deterministic`, `hash_sign_with_randomness` and
  `hash_verify`, with a `PreHash` of the twelve functions NIST's vectors
  exercise -- SHA-2, SHA-3, SHAKE128 and SHAKE256. A pure signature and a
  pre-hash one never verify as each other, nor does a pre-hash signature
  under another function. `PreHash::suits` says whether a function keeps a
  parameter set's strength; nothing enforces it, and the ontology records
  that as a partial requirement. Pure signing is still the one to prefer.
- **Checked against NIST's ACVP pre-hash vectors.** Bundled: 48 signing
  cases covering every function and 28 verification cases. The complete
  files -- now 624 signing and 504 verification cases across all three
  interfaces -- were run once and all pass.

- **`ic_sig::verify` verifies SLH-DSA and HSS/LMS.** `SignatureAlgorithm`
  gains `HssLms` and one algorithm for each of SLH-DSA's twelve parameter
  sets, and `PublicKey::from_spki` reads their keys: SLH-DSA per RFC 9909,
  pure with an empty context, and HSS/LMS per RFC 9708. Certificate and
  firmware-signing code now reaches both through the call it already uses.
  An HSS/LMS key names its own parameters, so `classical_bits` reads its
  strength from the key. RFC 9909's pre-hash key types are not read; such a
  key is `Unsupported`. Both enums are `non_exhaustive`, so this breaks no
  caller that compiled before.
- **Checked against OpenSSL for every SLH-DSA parameter set**, with a key and
  a signature OpenSSL 3.5.7 made for each, and against the RFCs' own test
  cases for HSS/LMS.

### Changed

- **The module's error state now stops the primitives, not only the policy
  layer.** Until now `ic_fips::enter_error_state` and a failed self-test
  stopped services requested through `ic_fips::check`, and a cipher or a
  signature called directly went on working. The state is now a flag in
  `ic_core::module` that every primitive crate reads. Once it is set, every
  operation that returns a `Result` returns `ModuleErrorState` -- sealing and
  opening, signing and verifying, key generation and agreement, key
  derivation, random generation, making a MAC or a cipher key -- and ML-DSA's
  `bool` interfaces return `false`. Keys and generators made before the
  failure are refused too. Nothing changes for a module that has not failed:
  the cost is one byte load per operation, and no signature changed.
- **A failed pairwise consistency test now puts the module into its error
  state**, for ML-KEM, ML-DSA, RSA and HPKE key generation. Until now it
  withheld the key and the module went on. The test's input is the module's
  own output, so a failure cannot be caused from outside.
- What cannot refuse is documented rather than implied: hash functions and
  XOFs, KMAC other than `verify`, a MAC object's `update` and `finalize`, and
  ML-KEM's deterministic interfaces have no error to return, and a block
  cipher object's per-block methods are left ungated by decision.
  `docs/FIPS.md` and `ic_core::module` say so, and a test enters the error
  state and requires every implemented algorithm in the ontology to be shown
  refusing. Running the self-tests before first use is still enforced only
  through `ic_fips::check`.

- **HPKE's `KeyPair::generate` runs a pairwise consistency test**, for
  X25519 and P-384: the public key is computed from the private key a second
  time and must match, or the key is withheld with `SelfTestFailed`. The
  ephemeral key `setup_sender` makes is not tested, so sending costs what it
  did.
- **SLH-DSA's `keygen` runs one too, and is much slower for it.** It signs
  with the new key and verifies the signature, which takes nine to thirty-six
  times what generating the key alone did: about 10 ms for the fastest
  parameter set and about 2 s for the slowest. It also needs the stack for
  one signature, up to 49,856 bytes. `keygen_internal` is unchanged, for a
  caller that cannot afford either.

- **The DRBGs are checked against NIST's ACVP vectors**, which neither was
  before: CTR_DRBG had no known answer of any kind. 210 cases -- CTR_DRBG
  over AES-256, and HMAC_DRBG over six hashes, with and without prediction
  resistance -- each driving instantiate, reseed and generate. All passed
  with no change to either mechanism.
- **`Rng` refuses entropy from a source that has stopped.** A seed from the
  operating system with eight equal bytes in a row, or a second draw that
  begins as the first did, is refused with `EntropyFailure` and puts the
  module into its error state. This catches a source returning zeroes; it is
  not an SP 800-90B health test and does not catch a weak or replayed one.
- **ECDSA, RSA PKCS#1 v1.5 verification and cSHAKE are checked against
  NIST's ACVP vectors.** ECDSA: 206 cases over P-256, P-384 and P-521,
  signing compared byte for byte and verification against NIST's verdicts
  -- the first published values P-521 has been held to. RSA: 108
  verification cases with SHA-256 at three modulus sizes. cSHAKE: the five
  of NIST's cases that are whole bytes. Everything passed with no change to
  the code. RSA-PSS and PBKDF2 are still not covered: NIST's samples use
  hashes this library does not pair with them.
- **TupleHash and ParallelHash are checked against NIST's ACVP vectors**:
  all 400 TupleHash cases, and the 13 ParallelHash cases that are whole
  bytes. KMAC gains one published value, for KMAC128; NIST's other KMAC
  cases are bit-oriented. Everything passed with no change to the code.
- **RSA verification, ECDH, KMAC and PBKDF2 are checked against Project
  Wycheproof**: 4,437 cases, among them 1,523 forged or malformed RSA
  signatures and 70 invalid ECDH public keys. Every verdict is honoured
  with no change to the code. These are the first outside values for
  RSA-PSS verification, KMAC256, PBKDF2, and ECDH on P-384 and P-521.
- **RSA PKCS#1 v1.5 signing is checked against Wycheproof's signatures**:
  77 of them, compared byte for byte, at three modulus sizes and three
  hashes. These reach the private-key operation without the CRT. RSA-PSS
  signing, which is randomized, is still held only by this library's own
  verifier.
- **Signatures, key agreement, AEADs, MACs, HKDF and key wrap are run
  against Project Wycheproof's malformed and edge-case inputs**: 4,546
  cases, among them 930 ECDSA signatures made wrong in their DER encoding
  or their values, all refused through `ic_sig::verify`. This is what
  found the Poly1305 defect above; nothing else in it needed a change.
- **The DRBG self-tests are known-answer tests now.** Each runs a NIST case
  through instantiate, reseed and generate. CTR_DRBG's used to check only
  that its output was reproducible and not constant, and HMAC_DRBG's
  compared against a value this implementation had produced.

### Fixed

- The README's algorithm table still said SLH-DSA was not implemented. It
  has been since 0.2.19.
- The ontology gave the longest HSS/LMS signature as 74,984 bytes. It is
  74,988: the count of signed public keys at its front was left out.

## 0.2.19

### Added

- **SLH-DSA, FIPS 205, in a new crate `ic-slhdsa`.** The stateless hash-based
  signature standard: all twelve parameter sets -- SHA-2 and SHAKE, at
  security categories 1, 3 and 5, small-signature and fast-signing -- with key
  generation, signing and verification for the pure interface and its
  context string. Signing is hedged by default, as the standard recommends,
  and deterministic on request. Nothing allocates: keys and signatures of
  7,856 to 49,856 bytes are written into the caller's buffers, and a long
  message is hashed in place. The ontology entry, `slh-dsa`, moves from
  planned to available. HashSLH-DSA and SP 800-230's parameter sets are not
  implemented.
- **Checked against NIST's ACVP vectors for every parameter set.** Bundled:
  all 120 key-generation cases, 48 signing cases and 30 verification cases,
  including NIST's invalid signatures. The complete files -- 336 signing
  cases compared byte for byte and 336 verification cases -- were run once
  and all pass; `scripts/gen_slh_dsa_vectors.py --full` and
  `IC_SLH_DSA_FULL` repeat that. A known-answer self-test joins the table
  (75). Twenty-two crates now.

## 0.2.18

### Added

- **A CNSA 2.0 profile**, `ic_ontology::profile::CNSA_2_0`: the suite as a list
  of algorithms rather than a strength floor, since that is what it is --
  ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512, and LMS and XMSS. Each
  member carries its role and whether this build implements it, and
  `choose(intent)` answers from the suite or not at all: it names no password
  hash and no random bit generator, so those intents have no answer under it.
  `ic profile cnsa-2.0` and the MCP `crypto_profile` tool return it. The list
  is from the NSA-authored IETF drafts `draft-jenkins-cnsa2-pkix-profile-05`
  and `draft-becker-cnsa2-tls-profile-05`; NSA's own advisory was not read,
  and no transition date is recorded. `Policy::CNSA` is unchanged and now
  says it is the CNSA 1.0 threshold.
- **An ontology entry for XMSS**, as planned and not implemented: it is in
  CNSA 2.0 and SP 800-208, and asking for it should resolve to an absence.

### Changed

- The SP 800-53 mapping for SI-7(15), code authentication, said LMS was not
  implemented. It is, as of 0.2.17; XMSS is what is missing.

## 0.2.17

### Added

- **HSS/LMS signature verification, in a new crate `ic-lms`.** The stateful
  hash-based signatures of RFC 8554, with RFC 9858's parameter sets, as NIST
  SP 800-208 approves them and CNSA 2.0 names for signing firmware and
  software: SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192, at every
  Winternitz width and tree height, in hierarchies of one to eight levels.
  `ic_lms::verify(public_key, message, signature)`, `verify_lms` for the bare
  forms, and `parameters` for a caller with a policy on parameter sets. No
  allocation, no panic on any input, at most 8670 hash calls per level.
- **It verifies and does not sign, on purpose.** An LMS private key is a set
  of one-time keys; signing twice with one lets a forger sign anything, and
  keeping the count right across crashes, restores and copies is a device's
  job. SP 800-208 requires hardware for it. The ontology says so as a
  critical constraint.
- **Checked against every published case**: RFC 8554 appendix F's two and RFC
  9858 appendix A's four, read out of the RFCs' text by script rather than
  typed. An independent implementation, required to reproduce RFC 9858's keys
  and signatures from their published seeds, supplies 21 more cases for the
  parameter sets the RFCs do not cover. A known-answer self-test joins the
  table (74). Twenty-one crates now.

## 0.2.16

### Added

- **A new crate, `ic-sig`: one `verify` for every signature algorithm**, over
  a public key parsed from a `SubjectPublicKeyInfo` and a signature in the
  encoding X.509 and TLS 1.3 carry. It is what a certificate validator or a
  handshake calls, and it existed twice outside this library --
  IronSocketLayer and IronPrivacyGuard each dispatched to IronCrypto's
  schemes themselves. It implements no algorithm: ECDSA on P-256, P-384 and
  P-521, Ed25519, RSA PKCS#1 v1.5 and PSS, and ML-DSA-44, -65 and -87 are
  `ic-ec`'s, `ic-rsa`'s and `ic-mldsa`'s. A signature that does not verify is
  one failure whether malformed, mis-sized or wrong; a key that cannot serve
  the algorithm named is the caller's error. RSA exponents above 2^32 - 1
  are refused, since the cost of verification is otherwise the peer's to
  set. Checked against signatures and certificates OpenSSL made. Re-exported
  as `ironcrypto::sig`. Twenty crates now.
- **`ic_core::sig::Signer`, an interface for a private key that can sign
  wherever it is held**, with `SignatureAlgorithm` and `Custody`. A TLS
  handshake or a certificate issuer written against it serves a key in an
  HSM, a TPM or a key service as it does one in memory. The interface is
  blocking and allocation-free; nothing implements it in this release.
- **NIST SP 800-53 Revision 5 controls in the frameworks knowledgebase**,
  beside CWE, ATT&CK and CMMC: the twelve that name a cryptographic mechanism
  -- SC-8(1), SC-12, SC-12(2), SC-13, SC-17, SC-23, SC-28(1), IA-5(1), IA-7,
  SI-7(6), SI-7(15) and CM-3(6). Titles and statements are the catalogue's,
  release 5.2.0, read from NIST's OSCAL content, and each says whether NIST's
  High baseline includes it. SC-13 and SC-12(2) are unmet, for the reason
  CMMC's SC.L2-3.13.11 is: no CMVP certificate. The rest are partial, with
  the mechanism pointed at and the gap named, or not applicable to a library.
  `ic ontology controls --framework sp800-53` and the MCP `crypto_controls`
  tool return them. FedRAMP's own baseline is not mapped: its published
  sources were being restructured, and a list from memory is not one to
  attest against.

## 0.2.15

### Added

- **HPKE with DHKEM(P-384, HKDF-SHA384)**, KEM `0x0011` with KDF `0x0002`, in
  `ic_hpke::p384`: `KeyPair` with `generate`, `from_private` and RFC 9180's
  `DeriveKeyPair`, and `setup_sender`, `setup_receiver` and
  `setup_sender_with_ephemeral`, returning the same `Context` as the X25519
  suite. With AES-256-GCM it is the HPKE of MLS cipher suite 7
  (`MLS_256_DHKEMP384_AES256GCM_SHA384_P384`), requested by IronPrivacyGuard.
  Public keys and encapsulations are uncompressed points, each validated on
  the curve; compressed points are refused. No published HPKE vector uses
  P-384, so `testvectors/hpke-p384.json` comes from an independent
  implementation that first reproduces the CFRG's twelve P-256 and P-521
  base-mode vectors and exchanges a message each way with
  pyca/cryptography's HPKE. A known-answer self-test joins the table (73).
- **The ontology entry says it is not FIPS-approved, and why.** Its
  primitives are approved -- ECDH P-384, HMAC-SHA384, AES-GCM -- but DHKEM
  extracts from `"HPKE-v1" || suite || label || Z` where SP 800-56C's
  two-step KDF extracts from `Z` alone.

### Changed

- `ic-hpke`'s key schedule and labeled HKDF run over SHA-256 or SHA-384. The
  X25519 suite's API and outputs are unchanged, and its vectors still pass.

## 0.2.14

Changes that make the library harder to misuse by an agent, and easier for
one to use correctly.

### Added

- **`ic_cipher::Sealer` and `Opener`: AEAD encryption that chooses its own
  nonces.** A sealer builds each nonce as SP 800-38D section 8.2.1's
  deterministic construction does -- a 4-byte sender tag, then a 64-bit
  counter -- returns it, and refuses rather than wraps when the counter runs
  out. An opener accepts only its sender's tag and only counters it has not
  passed, so replays and reordering are refused before the AEAD runs. Both
  work over AES-GCM, ChaCha20-Poly1305 and AES-GCM-SIV. A counter is unique
  only within its sealer; the documentation says what that requires of the
  key, and `Sealer::resume` restores a persisted counter. In the prelude.
- **The MCP `crypto_seal` tool draws the nonce when none is given**, returns
  it, and refuses a (key, nonce) pair it has already sealed under in this
  process. It keeps an HMAC of each pair under a per-process key, never the
  key. `ic seal` takes `random` in place of a nonce and prints the nonce used.
- **The documentation's Rust compiles and its sample output is checked.** The
  Rust blocks in the README, `docs/FIPS.md` and `docs/ONTOLOGY.md` run as
  doctests of `ironcrypto`; five of the six in `docs/` did not compile, and one
  was a diagram. The README's `ic recommend` sample and `docs/ONTOLOGY.md`'s
  `ic ontology show` sample are compared word for word with what the commands
  print. The registry's own examples were already compiled, by
  `examples_compile.rs`.
- **MCP tools to open, verify and derive.** `crypto_open` is `crypto_seal`'s
  inverse, and a wrong key, nonce, associated data or tag gives one error and
  no plaintext. `crypto_verify` checks ECDSA, Ed25519, ML-DSA and RSA
  signatures and answers `valid: true` or `false`, keeping errors for input
  it cannot interpret; RSA keys may be a SubjectPublicKeyInfo or a PKCS#1
  `RSAPublicKey`. `crypto_derive` is HKDF, checked against RFC 5869 A.1. An
  agent that needed any of these used to write and compile Rust for it.
  `crypto_seal` and `crypto_open` also take AES-GCM-SIV.
- **`ic lint` and the MCP `crypto_lint` tool** check Rust source for the
  known misuses -- literal nonces and keys, tags compared with `==`, passwords
  through a plain hash or PBKDF2 below 600 000 iterations, raw OS randomness,
  raw shared secrets as keys, CBC or CTR with no MAC -- and name the rule each
  finding breaks. They match text a line at a time, and every report says
  that a finding can be wrong, that no findings is not proof, and which rule
  (`wrap-secrets`) is not checked at all.
- **A rule against keys written into code**, `no-literal-key`, joins the
  always-in-force rules.
- **The always-in-force rules ship with the library**, as
  `ic_ontology::RULES`: nonce reuse, unauthenticated modes, tag comparison,
  password hashing, raw OS bytes, raw shared secrets, and wiping secrets, each
  with the reason and what to call instead. They were only in the
  repository's `AGENTS.md`, which no published package contains. The MCP
  server now sends them in its `instructions` when a client connects, the new
  `crypto_rules` tool and `ic rules` command return them, and the `ironcrypto`
  documentation lists them. A test fails if `AGENTS.md`, that documentation
  and `RULES` disagree.
- **Every package carries the README**, so the crates.io pages are no longer
  blank.

### Changed

- **The examples no longer teach nonce reuse.** The first example in the
  `ironcrypto` and `ic-cipher` documentation sealed under a constant key and
  an all-zero nonce, and the registry's AEAD examples passed an undefined
  `nonce`; all now use `Sealer`. The `prefer-counter-nonce` constraint and
  `AGENTS.md` name it as the first choice.

## 0.2.13

From a security audit on 2026-10-06 against CVE and RustSec, MITRE ATT&CK,
NIST FIPS 140-3 and CMMC 2.0. What it left open is recorded where it lives:
the knowledgebase's Partial and Unmet entries, and `docs/FIPS.md`.

### Security

- **PBKDF2 and SP 800-108 now have known-answer self-tests.** Both are
  approved KDFs available in the registry, and both were on the CAST
  exemption list with the reason "covered by the SHA-256 instantiation" --
  while being the SHA-256 instantiations, with no test behind them. 72 CASTs,
  where there were 70.
- **ECDSA `verify_prehash` refuses a digest narrower than the curve's
  strength**: 32 bytes on P-256, 48 on P-384, 64 on P-521. It accepted any of
  28, 32, 48 or 64 on every curve, so SHA-224 could stand under P-521; the
  ontology constraint said the hash had to be at least as strong as the curve
  and nothing enforced it. Calls that pass a strong-enough digest are
  unchanged; weaker ones now fail with `InvalidLength`. `ic_ec::min_prehash_len`
  gives each curve's floor.
- **Private-key types no longer print key material through `Debug`.**
  `ic_pkix::PrivateKeyInfo` and `MlDsaPrivateKey` derived `Debug`, which
  printed RSA primes, EC scalars and ML-DSA seeds, and `PartialEq`, which
  compared them with a short-circuiting `==`. `Debug` now shows the algorithm
  and public parts; equality compares secret parts in constant time. A test
  fails if any key-holding type derives either again.
- **DER writing leaves no stray key bytes.** `Writer::finish` wipes the part
  of the buffer past the encoding, which held a second copy of it, and the
  private-key `to_der`s wipe their output when a write fails part way.
- **ML-DSA reduces before each inverse NTT of an accumulated sum**, as FIPS
  204's reference code does. The inverse transform's first lane adds all 256
  inputs unreduced, and a worst-case sum of products overflows `i32`, which
  with overflow checks on is a panic. No input reaching it was found;
  outputs are unchanged.
- **HPKE wipes its base nonce** with the rest of a context's secrets.
- **Shamir refuses, rather than panics on, a secret too long for its share
  count** on 32-bit targets, where the output length could overflow.
- **`ic_hpke::doc_rng` is gone.** It was public, though hidden from the
  documentation, and produced a fixed, predictable stream; the example uses
  `ic_drbg::Rng::from_os()`.
- **`ic-rustls` requires rustls 0.23.45**, the version that fixed
  RUSTSEC-2026-0285, so a downstream build cannot resolve an older one.

### Changed

- **The FIPS posture says what the gate covers.** The self-tests, the error
  state and approved mode gate services requested through `ic_fips::check` or
  `guarded`; a primitive called directly does not consult them, because the
  primitive crates cannot depend on the policy crate. `docs/FIPS.md` said no
  service was available before `initialize()`, and the knowledgebase marked
  the self-test and error-state requirements met; both now say partial, with
  the gap, and enforcing the boundary is listed among what validation would
  still require.
- **CMMC practices that protect CUI are partial, not met**, since for CUI each
  also requires FIPS-validated cryptography (SC.L2-3.13.11), which this module
  does not have. The CWE and ATT&CK mappings cover the code added since 0.2.7
  -- HPKE, Shamir, `verify_prehash`, ML-DSA PKCS#8 -- and CWE-323 is partial
  rather than not applicable, since HPKE contexts enforce their own nonces.
- **CI runs with a read-only token and pins its actions to commit SHAs**; the
  self-hosted checkout keeps no token on disk. The advisory floors table cites
  every advisory below each floor, and warns once its review is a month old.

## 0.2.12

### Added

- **`ic_hpke::KeyPair::derive`**, RFC 9180's `DeriveKeyPair` for
  DHKEM(X25519): a key pair from at least 32 bytes of input keying material,
  deterministically. MLS's TreeKEM derives every node key this way, and
  IronPrivacyGuard needs it for MLS. Checked against RFC 9180 A.1.1, whose
  `ikmE` and `ikmR` now derive the appendix's keys.

## 0.2.11

### Added

- **Shamir secret sharing, `ic_cipher::shamir`.** Split a secret into up to
  255 shares, any `threshold` of which recover it and fewer of which reveal
  nothing, over GF(2^8) with `ic_cipher::gf`'s branch-free, table-free
  arithmetic. `split` and `combine` work in caller storage under `no_std`;
  `split_vec` and `combine_vec` return shares and a secret that wipe on drop.
  Shares carry no integrity, so the intended use is splitting a random key
  that protects data under an AEAD. IronPrivacyGuard wanted it for key
  backups. A module rather than a crate, so no new package. It has a
  self-test and an ontology entry, `shamir-gf256`, citing Shamir's 1979
  paper.
- **Two ontology terms.** `Class::SecretSharing` (`secret-sharing`) for
  Shamir, and `Body::Literature` in the standards knowledgebase for a
  construction no standards body defines, located by DOI. Both enums are
  exhaustive, so code outside this workspace that matches on either without a
  wildcard arm needs one; nothing in this workspace or its known dependents
  does.

- **HPKE, RFC 9180, in a new crate, `ic-hpke`.** Base mode with
  DHKEM(X25519, HKDF-SHA256) and HKDF-SHA256, over AES-128-GCM, AES-256-GCM or
  ChaCha20-Poly1305, with the exporter. Key pairs, sender and receiver setup
  (the sender's with a fresh ephemeral key, or a given one for test vectors),
  and contexts that seal and open in place, or into a `Vec` under `std`.
  Contexts refuse rather than reuse a nonce, a failed open does not advance the
  sequence, and an all-zero DH output is refused. No PSK, auth or auth-PSK
  modes. IronSocketLayer (for Encrypted Client Hello) and IronPrivacyGuard (for
  MLS) each needed it; both can now use this one. It has a self-test, an
  ontology entry, `hpke-x25519-sha256`, not FIPS-approved because X25519 is
  not, and RFC 9180 in the standards knowledgebase with two requirements tied
  to tests. Checked against RFC 9180 A.1.1 and an independent implementation
  written from the specification.

- **ML-DSA private keys in PKCS#8.** `ic_pkix::MlDsaPrivateKey` reads and
  writes RFC 9881's three forms -- the seed, the expanded key, and both -- for
  ML-DSA-44, -65 and -87, as strictly as `PrivateKeyInfo`, and writes back
  exactly what it read. `PrivateKeyInfo` is unchanged and still reports an
  ML-DSA key as `Unsupported` with its OID, so code matching on it keeps
  compiling. `ic-pkix` performs no cryptography, so whether a `both` key's
  halves agree is checked by regenerating the key with `ic_mldsa`, as the
  module documents. IronSocketLayer parsed these itself; it can now use this.
  Checked against keys OpenSSL 3.5.7 wrote in each form.

- **ECDSA verification over a caller-supplied digest.**
  `EcdsaP256Sha256::verify_prehash`, `EcdsaP384Sha384::verify_prehash` and
  `EcdsaP521Sha512::verify_prehash` take a digest instead of a message, for
  signatures made with a hash other than the curve's own, such as P-384 with
  SHA-512. The digest becomes the scalar as FIPS 186-5 specifies, truncated to
  the order's width when longer. Widths are limited to SHA-224 through SHA-512
  (`ic_ec::PREHASH_LENS`); SHA-1's 20 bytes are refused. The ontology's ECDSA
  entries gain a serious constraint: the caller must choose a hash at least as
  strong as the curve and bind which one it was. Checked against RFC 6979's
  P-256 and P-384 signatures for all four SHA-2 hashes, and P-521 signatures
  from OpenSSL.

### Fixed

- **`rust-version` is now 1.87, the oldest toolchain the workspace builds
  on.** It said 1.75, which stopped being true when the SIMD backends began
  calling `core::arch` intrinsics inside `#[target_feature]` functions without
  `unsafe`; on 1.75 to 1.86 `ic-cipher` does not compile. Found by
  IronSocketLayer's release check. The full gate and a new CI job now build the
  workspace with exactly the declared toolchain, so the number cannot drift
  again unnoticed. Length checks use `is_multiple_of`, which clippy asks for
  from 1.87; each tests a public length, and the compiled-code probes are
  unchanged.

## 0.2.10

### Performance

- **ML-DSA signing needs under half the stack it did in 0.2.9.** Signing no
  longer holds `s1`, `s2` and `t0` decoded: each row is decoded and
  transformed from the encoded key where it is used, then wiped. Hints are
  held as 32-byte bitmaps rather than 256-byte boolean arrays, and products
  accumulate in place. Verification decodes hints the same way. Full call
  depth on Cortex-M4 (thumbv7em, fat LTO, linked), before and after:

  | | sign | verify |
  |---|---|---|
  | ML-DSA-44 | 27.1 to 13.1 KB | 16.7 to 12.0 KB |
  | ML-DSA-65 | 34.8 to 15.2 KB | 18.2 to 13.0 KB |
  | ML-DSA-87 | 43.8 to 17.6 KB | 20.3 to 17.5 KB |

  **Signing is slower for it**, because `s1` and `s2` are decoded again on
  every rejection attempt: on x86-64, alternating old and new builds and
  averaging over 64 messages, ML-DSA-44 signing takes 1.075x as long, -65
  1.073x and -87 1.058x. Key generation, which signs a consistency probe,
  takes 1.04x to 1.06x as long; verification is about 1% faster. Outputs are
  identical: every ACVP case and the OpenSSL fixtures pass.

### Tests

- ML-DSA signing and verification are compared with the forms that held the
  key and the hints whole, kept under `cfg(test)`, for all three parameter
  sets: byte-identical signatures, deterministic and hedged, and the same
  verdict on valid signatures and on damage to the challenge, `z`, the hint
  indices and the hint counts.
- The hint bitmaps' packing and unpacking are compared with the boolean
  forms over random patterns either side of the weight limit and over
  arbitrary bytes.

## 0.2.9

### Performance

- **ML-KEM uses between a quarter and a half of the stack it did.** Key generation,
  encapsulation and decapsulation no longer hold the matrix `A`: each entry
  is sampled from `rho` where it is used, giving the same values, and the
  vectors are carried a row or an element at a time, with products
  accumulated in place. Every operation uses each entry of `A` once, so
  nothing is sampled twice. Full call depth on Cortex-M4 (thumbv7em, fat LTO,
  linked), before and after:

  | | keygen | encapsulate | decapsulate |
  |---|---|---|---|
  | ML-KEM-512 | 22.9 to 11.7 KB | 13.4 to 5.5 KB | 16.0 to 7.2 KB |
  | ML-KEM-768 | 32.7 to 12.8 KB | 18.9 to 6.8 KB | 21.6 to 8.8 KB |
  | ML-KEM-1024 | 44.5 to 14.2 KB | 25.4 to 7.3 KB | 28.3 to 9.8 KB |

  Key generation includes its pairwise consistency test, an encapsulation
  and a decapsulation. On x86-64, alternating old and new builds, ML-KEM-512
  is at parity, ML-KEM-768 about 3% slower and ML-KEM-1024 about 8% faster.
  Outputs are identical: every ACVP case and the OpenSSL fixtures pass.

### Tests

- K-PKE key generation, encryption and decryption are each compared with the
  held-matrix form they replaced, for all three ML-KEM parameter sets,
  including decryption of ciphertexts that encrypt nothing.
- Decapsulation is checked against FIPS 203's rule for every set: `K` for a
  valid ciphertext, and exactly `J(z || c)` for a tampered one, where the
  tests had checked only that the secret changed.
- `bench`'s `stack mlkem` group measures ML-KEM's peak stack and time.

## 0.2.8

### Renamed

- **The facade crate is now `ironcrypto`**, imported as `ironcrypto::`. It
  was `iron-crypto`, imported as `iron_crypto::`; that package stays on
  crates.io at 0.2.7 and receives no further releases. To move, change the
  dependency to `ironcrypto = "0.2.8"` and the paths from `iron_crypto::` to
  `ironcrypto::`; nothing else differs. The seventeen `ic-*` crates keep
  their names. The MCP server reports itself as `ironcrypto`.

### Performance

- **ML-DSA uses between a third and a tenth of the stack it did.** Signing, verification
  and key generation no longer hold the matrix `A`: each entry is sampled from
  `rho` where it is used, giving the same values, and keys,
  signatures and `w1` are encoded a row at a time. Peak stack on x86-64,
  measured by `bench`'s `stack` subcommand:

  | | sign | verify | keygen |
  |---|---|---|---|
  | ML-DSA-44 | 104.2 to 29.2 KiB | 66.8 to 18.3 KiB | 148.1 to 33.1 KiB |
  | ML-DSA-65 | 158.6 to 37.6 KiB | 106.4 to 19.8 KiB | 224.7 to 43.5 KiB |
  | ML-DSA-87 | 242.6 to 47.7 KiB | 174.5 to 17.8 KiB | 345.0 to 55.0 KiB |

  **Signing is slower for it.** It now samples `A` once per attempt rather
  than once per signature, and averaged over 64 messages it takes 1.66x
  (ML-DSA-44), 1.69x (-65) and 1.88x (-87) as long. Key generation, which
  signs a consistency probe, takes 1.4x to 1.55x as long. Verification is
  unchanged. Outputs are identical: every ACVP case passes.

### Changed

- **The curve tables no longer allocate.** Under `std`, P-256, P-384 and
  P-521 built their generator tables into a `Vec` on first use, so the first
  ECDSA operation of a process allocated; a caller that forbids allocation
  after start-up met that inside its first TLS handshake. Every table now
  lives in statics, a `OnceLock` per window, built where it is stored. That
  also stops Ed25519 building its 30 KiB table on the caller's stack before
  moving it in: the first Ed25519 signature now peaks at 8.1 KiB of stack
  rather than 36.4, and the first verification at 6.6 KiB rather than 24.9.
  Steady-state speed is unchanged within measurement noise.

- **HMAC-SHA384 and HMAC-SHA512 use less stack.** Their digest states carry
  SHA-512's 640-byte message schedule, so each HMAC is 1.7 KiB, and key setup
  built both states as locals before moving them into the result, beside a
  third for a long key. They are now absorbed in place, the long-key hash
  runs out of line, and for these two digests key setup and finalization stay
  out of line, so a caller that inlined them -- HKDF, say -- no longer
  carries their frames at once. One HMAC-SHA384 tag on Cortex-M4 (fat LTO,
  full call depth) now needs 7.9 KiB rather than 11.1, and HKDF-SHA384
  11.4 KiB rather than 14.8; on x86-64 HKDF-SHA384 needs 9.3 KiB rather than
  16.4. HMAC-SHA256 is unchanged in shape and stays inlined; timing is at
  parity for all of them.

### Added

- `ic_ec::prepare()` builds every curve table now rather than on first use,
  for callers that want the first operation to cost what later ones do. It
  is idempotent and does nothing under `no_std`, which has no tables.

### Tests

- `ic-ec/tests/cold_tables.rs` runs every curve's first use in a fresh
  process under a counting allocator and fails on any allocation. It fails on
  the previous tables, three allocations, one per NIST curve.
- RFC 4231 case 6, a key longer than the block, is now checked for
  HMAC-SHA384 and HMAC-SHA512 as well as HMAC-SHA256.
- `bench` measures peak stack per operation by painting it, byte-granular on
  any host, beside the time each operation takes.
- On-demand rows of `A`, and key generation's row-at-a-time encoding, are each
  checked against the held-matrix form for all three ML-DSA parameter sets.

## 0.2.7

### Security

- `Choice::mask` now hides its input range before negation as well as its
  output. Fat LTO on Cortex-M0 otherwise branches on the secret flag in byte
  selection, conditional copy and conditional swap. Results are unchanged.

### Tests

- Six additional core-helper probes gate byte selection and four-byte
  equality, zero checking, big-endian ordering, conditional copy and swap.
  The gate now checks nineteen probes on each of four targets.

## 0.2.6

### Security

- ML-DSA reduction and decomposition and ML-KEM compression now hide both
  the input and result ranges of sign extraction. Fat LTO on Cortex-M0
  turned their masks back into secret-dependent branches even after the
  division fixes in 0.2.5. Numerical results are unchanged.

### Tests

- `ic timing` now measures ML-DSA rounding and ML-KEM compression with
  fixed versus random synthetic coefficient batches. Input preparation is
  outside the timed region; all outputs are retained. These measurements
  report evidence on the running host and do not gate CI.
- Thirteen compiled-code probes reject branches, division and unresolved
  calls on x86-64, Cortex-M0, Cortex-M4 and RISC-V, in CI and the full local
  gate. Their coverage and limitations are in `docs/CONSTANT_TIME.md`.

## 0.2.5

### Security

- **ML-DSA and ML-KEM no longer divide secret-dependent values.** ML-DSA's
  `decompose` and `power2round` divided by `2*gamma2` and reduced modulo `q`
  by division, on signing's `w - c*s2` and key generation's `t0` -- on every
  target, x86-64 included -- and `decompose` branched on its fold. The module
  said those values were public; they are not. Both now use shifts, masks and
  small multiplications (FIPS 204's reference forms), checked against
  Algorithms 35 and 36 over every residue. ML-DSA's secret-coefficient
  sampler and ML-KEM's compression each compiled to a division-library call
  on Cortex-M0, which has no high-half multiply; ML-KEM's is the KyberSlash
  channel, in `decapsulate`. Both are now multiplications. Outputs are
  unchanged -- every ACVP vector passes -- and x86-64 timing measured at
  parity.
- **AES-KWP unwrap no longer branches on the unauthenticated length.** The
  length field is decrypted before anything is authenticated; its
  plausibility check short-circuited and the padding check looped from it, so
  timing on a forged ciphertext revealed whether it decrypted to a plausible
  length and that length mod 8. Both are now masks over fixed work, and the
  compiled check has no branches on x86-64, Cortex-M0, Cortex-M4 or 32-bit
  RISC-V. Results are unchanged: the SP 800-38F length rule and the zero
  padding rule are the same, and every vector passes.
- **Hex and Base64 no longer branch on the characters of a secret.** PEM
  private keys are Base64 and the CLI takes keys as hex. The decoders' source
  was branch-free, but checking each character's validity with an early
  return let every compiler targeted here -- x86-64, Cortex-M0 and M4, 32-bit
  RISC-V -- compile the character-class test into short-circuit branches,
  revealing each secret character's class; and the encoders looked characters
  up in a table indexed by secret bits. Encoding is now arithmetic, and
  decoding accumulates validity and rejects once at the end, leaving nothing
  decoded behind. The compiled code was re-read on all four targets. Also
  stricter: `=` is accepted only as trailing padding, where it was accepted
  anywhere and decoded as zero.
- **Curve and RSA arithmetic is constant time on 32-bit RISC-V.** It used
  `u128` sums, and on `riscv32` the compiler builds 128-bit carries from
  comparisons joined by branches -- on secret data, as `SECURITY.md` recorded:
  20 per Curve25519 field multiplication, 100 to 248 per NIST point addition,
  6 in RSA's Montgomery multiplication. On `riscv32` none of it uses `u128`
  now. Curve25519 has a field of ten 26- and 25-bit limbs; the NIST fields and
  RSA keep their representation and run on 32-bit words with `u64` sums,
  computing bit for bit what the 64-bit code does. Every remaining branch in
  the compiled code was traced to a public value. `--cfg ic_limb32` selects
  the 32-bit forms on any target, which is how every vector is run against
  them; under test each is also compared with its 64-bit counterpart. 64-bit
  targets are unchanged and measured at parity.
- **RSA's CRT recombination** computed `q * h` with a function documented as
  used only by key generation. It is on every private operation, and both
  operands are secret. It branches only on widths, which are public; its
  documentation now says so, and on `riscv32` its products are the 32-bit
  form.

### Performance

- **NIST generator multiplication about 35-50% faster, and ECDSA signing
  about 15-30%**, on P-256 in paired A/B runs (34 to 17-23 microseconds for
  `k*G`). The generator table now accumulates in homogeneous projective
  coordinates with Renes, Costello and Batina's complete addition, adding
  affine table entries, where the Jacobian addition it replaces had to
  compute an addition and a doubling and select between them. Only there:
  moving every point to those formulas was tried and measured, and made
  variable-base multiplication, and so ECDH, slower (71 to 90 microseconds),
  because their doubling costs more. Results are unchanged; every existing
  vector still passes.

### Tests

- The complete group law, Jacobian and projective, is checked on all three
  curves against a textbook affine reference, including equal, opposite and
  identity operands.

## 0.2.4

X.509 certificate issuance, and interoperability tests against OpenSSL.
Additions only: no existing code path changed, so everything 0.2.3 produced,
this produces.

### Added

- **X.509 certificate issuance**, `ic_pkix::cert`, for one profile: a CA and
  the leaves it signs, with basic constraints, key usage, extended key usage
  (TLS server and client), subject alternative names (DNS and IP) and key
  identifiers, signed with ECDSA P-256 or P-384, Ed25519, or ML-DSA-44, -65 or
  -87 (RFC 9881). Signing stays with the caller, since this crate performs no
  cryptography: `write_tbs_certificate` gives the bytes to sign and
  `write_certificate` wraps the signature. `write_ml_dsa_public_key` gives the
  `SubjectPublicKeyInfo` for an ML-DSA subject. Parsing certificates remains
  out of scope. Ed25519 and ML-DSA certificates are byte for byte those
  OpenSSL 3.5.7 issues from the same inputs; ECDSA chains issued here pass
  OpenSSL's `-x509_strict`. Requested by HyperMachine, to drop `rcgen` and
  with it `ring`.

### Tests

- **All six ML-KEM and ML-DSA parameter sets are checked against OpenSSL
  3.5.7**, from fixtures OpenSSL produced: keys regenerated from OpenSSL's
  seeds match OpenSSL's, deterministic ML-DSA signatures equal OpenSSL's byte
  for byte with and without a context string, OpenSSL's hedged signatures
  verify, and OpenSSL's ML-KEM ciphertexts decapsulate to its secrets. The
  NIST vectors show each set is correct; these show it reads other
  implementations' keys, ciphertexts and signatures the same way. The reverse
  directions -- OpenSSL decapsulating ciphertexts made here and verifying
  hedged signatures made here -- were checked by hand for all six, since they
  need OpenSSL at test time. `SECURITY.md` says which is which.

## 0.2.3

Every parameter set of both post-quantum standards, and faster AES-GCM.
Everything is added; nothing is removed or changed. Every key, signature,
MAC, ciphertext and shared secret the previous release could produce, this
one produces byte for byte.

### Added

- **ML-KEM-512 and ML-KEM-1024**, as `ic_mlkem::MlKem512` and
  `ic_mlkem::MlKem1024`, each checked against every NIST ACVP key-generation
  and encapsulation case for its parameter set: 25 of each, from the same
  pinned ACVP-Server commit as ML-KEM-768's. FIPS 203's three sets differ in
  five numbers, so the scheme is now written once, as ML-KEM-768's code with
  those five lifted out, and instantiated per set. ML-KEM-768 is byte for byte
  what it was, and its vectors, tests and self-test pass unchanged. Each new
  set has an ontology entry, a FIPS self-test (`TEST_COUNT` is 66, the
  integrity tag recomputed), a compiled example and hostile-ciphertext
  coverage. `recommend --post-quantum` still offers ML-KEM-768, now with
  ML-KEM-1024 as the alternative and a stated reason for passing over 512.
  Requested by HyperMachine, which offers all three and could not migrate one
  without the others.
- **ML-DSA-44 and ML-DSA-87**, as `ic_mldsa::sign44` and `ic_mldsa::sign87`,
  with the same functions as `ic_mldsa::sign` (ML-DSA-65). Each is checked
  against every NIST ACVP key-generation case and every external, pure
  signature case for its set -- 25 and 30, the signatures 15 deterministic and
  15 hedged -- from the same pinned commit. The scheme is ML-DSA-65's code
  with its parameters lifted into a macro; what does not depend on the set,
  the message framing and `PreHash`, is shared, so all three modules take the
  same `PreHash` type. ML-DSA-65 is byte for byte what it was. Each new set
  has an ontology entry, a FIPS self-test (`TEST_COUNT` is 68), a compiled
  example, and the full hostile-input suite, which now runs unchanged against
  every set. `recommend --post-quantum` still offers ML-DSA-65 for
  signatures, with ML-DSA-87 as the alternative. Also requested by
  HyperMachine.

### Fixed

- `recommend` said a fallback choice was "the only available algorithm" for
  its policy whether or not it was. That was true while every family had one
  member; with three ML-KEM sets it would have told a caller there was no
  choice when there was. It now says so only when it is so.

### Changed

- **AES-GCM counter mode has an AES-NI kernel of its own**, and AES-128-GCM
  over 16 KiB goes from 3.1 to 4.1 GiB/s; AES-256-GCM is now about 2.5 to
  3x ahead of RustCrypto. GCM used to reach AES through `encrypt_blocks`
  eight blocks per call, building the counters and XORing the keystream a
  byte at a time around each call, which ran at 8.5 GiB/s where one call
  runs at 15. `aes::x86::ctr32_xor` builds the counters in place, XORs the
  keystream from registers, and is one call per message. It is reached
  through a crate-private `Ctr32` trait, so no public trait changed; every
  other backend keeps the previous loop, which the kernel is tested against
  at every length from 0 to 300 bytes and at counters that wrap inside the
  32-bit field partway through a group.

## 0.2.2

A crash fix, a constant-time fix, and speed. One addition to the public
API, `Hkdf::expand_from`; nothing removed or changed. Every key, signature,
MAC and shared secret is what 0.2.1 produced.

### Fixed

- **RSA-4096 key generation panicked, every time.** So did
  `RsaPrivateKey::from_primes` with 2048-bit primes, which is how
  `ic-rustls` loads an RSA-4096 key whose PKCS#8 carries its primes: "index
  out of bounds: the len is 64 but the index is 64". Computing
  `d = (1 + m*k) / e` needs a word more than the modulus, and at 4096 bits
  the modulus fills every word a `Uint` has. The multiply dropped its top
  carry, and the addition and division then indexed past the end. A fix that
  only bounded those loops would have derived a wrong `d` without a panic;
  the intermediate now has its own buffer one limb wider, and the result must
  divide exactly and fit. 2048 and 3072 were unaffected. Under
  `panic = "abort"` the panic takes the process down. Reported from
  HyperMachine, which found it by generating a 4096-bit key.

### Security

- **NIST-curve field subtraction branched on a secret on Cortex-M0.** Adding
  the modulus back after a borrow added it as a constant, and the compiler
  specialised the carry chain around P-256's and P-384's limbs, which are 0
  and 2^32 - 1, into selects. Cortex-M0 has no conditional move, so each
  select became a branch on the borrow: 8 per P-256 point addition and 6 per
  doubling, in the arithmetic of ECDSA signing, ECDH and key generation.
  Subtraction now adds `m & mask`, with the mask behind `black_box`. That
  leaves nothing to specialise, and it is one addition where it was an
  addition and a selection. Every NIST point, field and lookup function now
  compiles for `thumbv6m` with no branch on secret data. Found by reading the
  generated code, not by a test: the source had no branch to find.
- Every runtime selection in the NIST field code goes through a new
  `select_ct`, which puts the same `black_box` barrier on its mask that
  `ic_core::ct::Choice` does. This is defence in depth: with rustc 1.98,
  removing it brings no branch back. It costs up to 5% on x86-64. The curve
  constants computed at compile time use `to_mont_const` and
  `mont_mul_const`, which cannot use the barrier. The runtime versions keep
  the original names, so a constant that reached for one would not compile.

### Changed

- **SHA-256 on short inputs, and so HMAC and HKDF, is 2 to 3 times faster**
  on x86-64 with SHA-NI. A block assembled in SHA-256's internal buffer --
  the tail of any message not a multiple of 64 bytes, and every final
  padding block -- was compressed by the portable round function, which also
  wipes its schedule with volatile stores on every block. Only whole blocks
  passed straight to `update` reached SHA-NI. Short messages are mostly such
  blocks, so a 200-byte hash ran at a third of the bulk rate, and HMAC, which
  finishes two hashes per tag, fared worse. Measured, best of nine: SHA-256
  of 200 bytes from 278 to 141 ns, HMAC-SHA256 of 200 bytes from 785 to
  304 ns, a 32-byte HKDF-Expand from 697 to 244 ns. Found from an
  IronSocketLayer measurement against ring. Bulk hashing is unchanged.
- **AES-GCM is about 1.75x faster** on x86-64 with `PCLMULQDQ`: AES-128-GCM
  over 16 KiB from 1.8 to 3.1 GiB/s, and AES-256-GCM from 1.4x to about 2.0x
  ahead of RustCrypto. Splitting the AEAD showed GHASH was three quarters of
  its time, at 2.6 GiB/s against 15 for raw AES-NI. The four-block path
  called the multiply per product, and every call swapped `H` into register
  order again, reduced its own product, and returned it through memory. A
  new kernel takes eight blocks per group, keeps the accumulator in a
  register for the whole buffer, and sums the eight products unreduced
  before one reduction, which is sound because every step after the
  multiplies is linear over GF(2). GHASH alone is now 6.6 GiB/s. `H^5` to
  `H^8` are computed only once an input reaches eight blocks, so short
  messages pay nothing for them.
- `Zeroize` for byte slices writes eight bytes per volatile store instead of
  one, and SHA-256 no longer wipes its state twice on finalisation. Short
  HMAC-SHA256 moved from 1.3x to about 1.15x behind RustCrypto, whose `hmac`
  does not wipe at all.
- HMAC key setup builds one pad and wipes the block it used, 64 bytes for
  SHA-256, where it built two and wiped both at the widest digest's 144:
  123 to 92 ns. When a key longer than a block is hashed first, that hash is
  now wiped too; it is key-equivalent and was left on the stack.

### Added

- `Hkdf::expand_from`, HKDF-Expand from a MAC already keyed with the PRK, for
  deriving several outputs from one secret -- a TLS 1.3 key, IV and finished
  key -- without keying for each. Byte-for-byte `expand`'s output; it shares
  the one expansion loop rather than copying it. Worth about 8% on that
  three-label pattern now that key setup is cheap. Additive, so `expand` and
  every existing caller are unchanged.

- GHASH's powers of `H` are wiped when it is dropped. Only `H` and the
  accumulator were before, so `H^2` to `H^4`, as key-derived as `H`, stayed
  in memory after every AES-GCM operation.

### Documentation

- **On 32-bit RISC-V the curve and RSA arithmetic is not constant time**, and
  `SECURITY.md` now says so, with a table of what was checked on which target.
  Without a carry flag or a conditional move, the compiler builds 64- and
  128-bit carries from 32-bit comparisons joined by branches, in the Ed25519
  and X25519 field, the NIST fields and RSA's Montgomery multiplication. The
  fix is a field implementation on 32-bit limbs, and it has not been written.
  The README's "portable constant-time everywhere" was wrong for that target
  and now says so.

## 0.2.1

Performance, and one fix that was also a performance problem. No public API
changed, no algorithm changed, and every key, signature and shared secret is
byte for byte what 0.2.0 produced.

### Fixed

- **Deriving a NIST-curve public key skipped the generator table.** ECDSA and
  ECDH public-key derivation on P-256, P-384 and P-521 multiplied the
  generator with `mul_scalar` directly, not through `mul_generator`, the
  funnel whose documentation said every generator multiplication went through
  it. The answers were right, so no test noticed. With `std`, a P-256 public
  key took 185 µs where signing, which does use the table, took 54 µs. It now
  takes 38 µs, and P-384 and P-521 are faster by the same factor, about 4.6
  to 4.9x.

### Changed

- **ECDH on the NIST curves is 2.2 to 2.5 times faster**, with or without
  `std`. Multiplying an arbitrary point used a double-and-add-always ladder,
  one addition per bit. It now walks the scalar four bits at a time against
  `1..=8` times the point, built per call and selected with conditional
  moves: the same signed radix-16 recoding and constant-time lookup as the
  generator table, which it now shares. It is still constant time, and it
  needs no storage beyond eight points on the stack. Measured with `std`,
  medians of interleaved runs: P-256 216 to 88 µs, P-384 787 to 363 µs,
  P-521 1909 to 872 µs.
- **ECDSA on `no_std` is about twice as fast.** Without the table, the
  generator is multiplied the windowed way above, so signing and key
  generation get that speed-up. Verification was running the generator half
  through the constant-time ladder although every input to it is public. It
  now computes both halves over one shared chain of doublings in variable
  time, 2.4x faster on every curve: P-256 261 to 110 µs.

- **Ed25519 on `no_std` is two to three times faster.** Embedded builds had
  none of the work that made the `std` path fast, because that work was tied
  to a 40 KB table cached in a `OnceLock`. The parts that need no storage now
  run there too. Signing multiplies the basepoint with the table's signed
  radix-16 method against one window of eight multiples, built on the stack
  and discarded: 252 doublings and 64 additions, where the bit-at-a-time
  ladder did 256 of each, still constant time. Verification computes `[S]B`
  and `[k]A` over one shared chain of doublings, as `std` does, with the
  basepoint's odd multiples built per call. The basepoint itself is now a
  constant rather than decompressed, a field square root, on every call.
  Measured on one x86-64 machine with `ic-ec` built without `std`, medians of
  four interleaved rounds: signing 88 to 45 µs, verification 134 to 46 µs,
  public-key derivation 87 to 43 µs. Verification without `std` now matches
  verification with it. The `std` path is unchanged within noise; its
  verification loop is now shared with the `no_std` one and was measured
  before and after.

### Tests

- On all three NIST curves, the windowed multiplication is held to the old
  ladder, kept as a test-only reference. The checks run on the generator,
  another point and the identity, with `n - 1` (whose top nibble exercises the
  extra carry digit) and runs of 7, 8 and 9. The shared-doubling verification
  is held to two separate ladders and to the `std` path. Dropping the carry
  digit, dropping the sign, or crossing the two tables each fails them. The
  new builds reproduce the old builds' public keys, RFC 6979 signatures and
  ECDH shared secrets byte for byte, with and without `std`.
- `iron-crypto` checks that no code outside the funnels multiplies a base
  point directly. Whitespace is removed before matching, since the offending
  calls were split across lines. The test fails against the old
  `ecdsa.rs`.
- The new Ed25519 paths are compiled into the ordinary test suite, which runs with
  `std` and so would otherwise never execute them: the windowed multiplication
  against the ladder on scalars chosen for the recoding's carries, and the
  table-free verification against both the tabled one and two independent
  ladders. Dropping the sign, shifting the lookup by one, or swapping
  addition for subtraction each fails them. Separately, an `ic-ec` built
  without `std` passes the RFC 8032 self-test and produces the `std` build's
  public keys and signatures byte for byte, over 64 keys.
- The basepoint's constant limbs were computed outside the crate from
  `y = 4/5` and the curve equation. A test holds every coordinate, `T`
  included, to what decompressing the RFC 8032 encoding gives. A wrong `T`
  compresses correctly and corrupts every addition, so compression alone would
  not catch it; the test fails when one limb of `T` is off by one.

## 0.2.0

Contains breaking changes to `ic-pkix` and `ic-ec`, and removes a handful of
public items elsewhere; see below. Under Cargo's rules for `0.x` versions that
makes this 0.2.0 rather than 0.1.4: a `0.1` requirement will not pick it up
until the dependent says so.

### Fixed

- **`ic-pkix` refused P-521 keys as an unsupported curve.** `ic-ec` implements
  P-521 -- ECDSA and ECDH -- and the encoding layer had simply never been told
  its OID, so a P-521 key could be generated and used but not exported or read
  back. It now parses and writes P-521 SPKI, PKCS#8 and bare SEC1 keys.
- **An EC key on a curve this build does not implement was an error**, though
  `Unsupported` exists precisely so such keys are reported rather than refused
  and the caller can say what it found. Every other unimplemented algorithm
  already worked that way. These keys now come back as `Unsupported`, carrying
  the named curve's OID rather than `id-ecPublicKey` -- which every EC key
  shares, and which would say nothing about what is missing. As before, the
  writer will not emit one.

- **`recommend` chose AES-GCM on 32-bit x86, where it is about forty times
  slower than ChaCha20-Poly1305.** The ontology reported
  `hardware-accelerated` whenever the CPU had AES-NI and `PCLMULQDQ`, but the
  carry-less GHASH exists only on x86-64 with `std`; everywhere else AES-GCM
  runs on the portable GHASH. Measured on one machine, a 32-bit build ran
  AES-256-GCM at 10.7 MiB/s against 450 MiB/s for the ChaCha20-Poly1305 it
  had rejected. The report and the dispatch now use one predicate,
  `ic_core::cpu::has_ghash_clmul`, so they cannot disagree. The same fix
  covers a `no_std` x86-64 build with `+aes,+pclmulqdq`. x86-64 with `std` is
  unaffected.
- **CI had been failing on every push since before 0.1.2**, so none of its
  checks were gating anything. The four `no_std` builds failed on an unused
  import inside `ic-ec`'s generator-table macro, which only CI's
  `-D warnings` turns into an error. The zero-dependency job never ran its
  check at all: the scripts in `scripts/` were committed without the
  executable bit. Both are fixed, and every job passes locally under CI's
  flags.

### Breaking

- `ic_pkix::KeyAlgorithm` gains a variant, `EcP521`. The enum is not
  `#[non_exhaustive]` -- deliberately, since its documentation asks callers to
  match on it exhaustively -- so a downstream `match` without a wildcard arm
  stops compiling. The fix on that side is one arm; `ic-cli` needed exactly
  that.
- `PublicKeyInfo::from_der` and `PrivateKeyInfo::from_der` now return
  `Ok(Unsupported { .. })` for an unknown curve where they returned `Err`. A
  caller that relied on the error to reject such keys still rejects them if it
  handles `Unsupported`, which it already had to for unknown algorithms.
- **`ic-ec`'s internals are no longer public.** The `field`, `scalar` and
  `nist` modules were `pub` because the crate's own benchmarks reached into
  them, which made every limb layout and helper part of the semver contract.
  The supported API -- `Ed25519`, `X25519`, `P256`, `P384`, `P521` and their
  key types -- is unchanged. Going with them: `EcdsaCurve::SIGNATURE_ID`, which
  duplicated `Algorithm::ID` and was never read, and the `generator_table_for!`
  macro, which was `#[macro_export]`ed to the crate root and expanded to paths
  that are now private. `ed25519::Point::mul_scalar_vartime` is crate-private.
- The `*_for_bench` functions in `ic-ec` sit behind a new `bench-internals`
  feature, which `bench/` turns on. Nothing under that feature is covered by
  semver.
- `ic_mlkem::sample::matrix_xof` and `ic_mldsa::sample::{matrix_xof,
  bounded_xof}` were `#[doc(hidden)] pub` -- hidden, but still public API --
  and nothing outside their own tests called them. They are now test-only.

### Documentation

- **The post-quantum crates' front pages on docs.rs still called them
  unverified.** 0.1.3 corrected their crates.io descriptions and `SECURITY.md`,
  but `ic-mldsa`, `ic-mlkem` and `ic-cipher`'s AES-GCM-SIV module docs, the
  `iron-crypto` front page, `ic-vectors`, and the SBOM `ic sbom` emits all
  still said "experimental" or "no signature scheme yet". All now state what
  the ontology records: 50 ACVP cases for ML-KEM-768, 55 for ML-DSA-65, all 50
  RFC 8452 cases for AES-GCM-SIV.
- The facade says that ARM gets hardware AES but not hardware GHASH, so
  AES-GCM there is limited by a portable GHASH and `recommend` prefers
  ChaCha20-Poly1305.

- `der::Writer` now says, with a doctest, that fields are pushed last first.
  Pushing them in their natural order produces valid DER with the fields
  reversed -- it parses, and means something else -- and nothing said so. The
  writer's direction is unchanged: building backwards is what lets it emit a
  length before the content it measures, in one pass and without allocating.

### Tests

- Keys generated by OpenSSL 3.5.7 are now checked in both crates. `ic-pkix`
  round-trips OpenSSL's P-521 SPKI and PKCS#8 byte for byte, which exercises the
  writer's long-form lengths against an independent encoder; the existing
  round-trip tests only ever compared this crate's output with itself.
  `iron-crypto` confirms that `ic-ec` derives OpenSSL's public point from
  OpenSSL's private scalar, and that a signature made with the parsed key
  verifies under OpenSSL's separate public-key file.
- Two guards in `ic-cli`, so the drift above cannot recur silently. One holds
  every crate description, every module doc and every SBOM entry to the
  ontology: a crate with no `experimental` entry may not describe itself as
  untested. Run against 0.1.3's docs it reports fourteen claims in eight
  files. The other checks that each crate's `std` feature turns on `std` in
  every dependency that has one. A workspace build unifies features, so a
  missing forward never shows up in the test suite -- only for a caller who
  depends on that crate directly, who would silently lose SHA-NI, AVX2 and
  AES-NI.
- `iron-crypto` checks the ontology's backend report against what AES-GCM
  actually runs. `ic-ontology` cannot see `ic-cipher`, and its own test
  compared the report with the formula it was computed from, so it passed on
  32-bit x86. The new test fails there against the old predicate and passes
  against the new one. CI gains a native 32-bit x86 job so it runs there.

## 0.1.3

Metadata and documentation. No code path changed; the one addition is a
registry entry for an algorithm this library does not implement.

### Fixed

- **`ic-mldsa`'s crate description said "incomplete, no signature scheme yet".**
  It has had `sign`, `verify`, the prehash variants and a deterministic variant
  for some time, and passes 55 of NIST's ACVP vectors. The description was
  written before any of that and never updated, so crates.io was telling people
  the crate was a stub.
- **`ic-mlkem`'s said "experimental, not vector-tested".** It passes 50 ACVP
  cases. Same cause.
- **`SECURITY.md` still called ML-KEM-768, ML-DSA-65 and AES-GCM-SIV
  experimental** and said no ACVP or RFC vector was wired in. All three have
  been vector-tested since before 0.1.1; the ontology and the README were
  updated at the time and this file was not.

A crate description is fixed to the version that carried it, so the wrong text
stays visible on 0.1.2 and earlier. This release is what replaces it.

### Added

- An ontology entry for **SLH-DSA (FIPS 205)**, with status `planned` and no
  code behind it. This library implements ML-DSA-65 and not SLH-DSA, and
  without an entry a request for it resolved to nothing at all rather than to
  an absence — `ic ontology show slh-dsa` now explains what it is, why someone
  would want it over ML-DSA, and that it is not here. `recommend` still returns
  ML-DSA-65, since a planned entry is not selectable.

## 0.1.2

Performance, and one addition to the public API. No algorithm changed, no
encoding changed, and every published test vector passes exactly as before.

### Added

- `ic_ec::Ed25519VerifyKey`, a public key with its curve point already
  recovered. Verification needs the key as a point, and decompressing one is a
  field exponentiation — about two microseconds against the twenty a
  verification takes. A caller checking more than one signature against the
  same key should hold one of these rather than pay that each time, which is
  the same reason `Ed25519Key` exists on the signing side.
  `Ed25519::verify` still takes bytes and builds one per call, so nothing that
  worked before needs changing.

### Changed

- **SHA-512 is about 1.5x faster**, from 715 to roughly 1075 MiB/s, and now
  within a few percent of RustCrypto. Its message schedule is computed with
  AVX2 and interleaved into the rounds four words at a time, where it runs in
  the issue slots the round chain leaves empty. Runtime-detected; targets
  without AVX2 keep the portable path.
- **Ed25519 signing is about 1.9x faster**, from 1.6x behind dalek to 1.17x
  ahead. Three things, in the order they were found: scalar reduction was long
  division, one bit at a time, and now folds using the six digits of
  `L - 2^252`; additions take their right-hand side in Niels form, which is
  four multiplications instead of nine, or three when the stored point is
  affine; and doublings stop at the completed form, since a doubling never
  reads `T`.
- **Ed25519 verification is about 1.3x faster** in absolute terms, though it
  remains roughly 1.25x behind dalek. It shares the changes above, and no
  longer inverts a field element to leave the doubling chain — that conversion
  is four multiplications, and the inversion was running whenever the scalar
  was even.
- Curve25519 field elements carry their reduction differently: both
  `carry_reduce` and `weak_reduce` take their five carries at once rather than
  walking the limbs in order. Same values, shorter dependency chain.

### Notes

`README.md` carries the measured comparison against RustCrypto and dalek, and
what the two rows still behind — SHA-512 and Ed25519 verification — are made
of. The source records the attempts that did not work, so they are not tried
again.

## 0.1.1

The first complete release: all eighteen crates, built from one tree.

0.1.0 reached crates.io as thirteen of the eighteen. `ic-ec` never published —
`cargo publish` refuses a dirty working tree, and that crate was being edited
when the publisher reached it — so `iron-crypto`, `ic-cli`, `ic-fips`,
`ic-mlkem` and `ic-rustls` had nothing to depend on and did not publish either.
0.1.1 has all of them, and carries the portable AES and SHA-3 work that
predates it.

## 0.1.0

Partial; see above. Prefer 0.1.1 or later.
