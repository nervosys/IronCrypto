![IronCrypto — decentralized, secure, forged](media/images/ironcrypto_banner.jpg)

**Agentic-first cryptography in pure Rust, with a machine-readable ontology.**

Zero dependencies. No C. No build scripts. `no_std` from the ground up,
cross-compiled for ARM Cortex-M, RISC-V, and WebAssembly. Implemented primitives
are checked against published vectors or independent reconstructions; see
[test provenance](docs/FIPS.md). Usable as a [rustls](https://docs.rs/rustls)
provider, so it can carry TLS.

*Zero dependencies* means every crate that implements an algorithm depends on
nothing outside this workspace, checked per crate on each build. The rustls
adapter is the one exception and necessarily so; see
[Supply chain](#supply-chain).

```console
$ ic recommend encrypt-message --fips
use: aes-256-gcm
  AES-256-GCM is CNSA 2.0's authenticated encryption, AES with 256-bit keys,
  and keeps 128-bit strength against a quantum adversary. On a CPU without AES
  instructions the portable constant-time AES is far slower, and
  ChaCha20-Poly1305 is the second option where a protocol defines it.
  call: ic_cipher::Aes256Gcm

must observe:
  [critical] Never reuse a (key, nonce) pair.
      Reuse leaks the authentication subkey, allowing forgery of arbitrary
      messages, and XORs the two plaintexts together.
  [serious] Let ic_cipher::Sealer choose the nonce: a sender tag and a strictly
      increasing counter, never reused within it. For an at-rest store that can be
      restored from a backup or cloned, use ic_cipher::Sealer::derive, which
      makes a new session key from a fresh salt each time the store opens;
      never persist and resume a counter there. Otherwise derive the nonce
      from a counter yourself, or draw 96 random bits and bound the number of
      messages per key.
      Random 96-bit nonces collide with meaningful probability past 2^32 messages.

considered and rejected:
  chacha20-poly1305: Not approved for the FIPS approved mode of operation.
  aes-128-gcm: Approved, but CNSA 2.0 names AES with 256-bit keys only, and
    AES-128 keeps 64-bit strength against a quantum search.
  aes-cbc: Unauthenticated; needs a separate MAC and invites padding oracles.
```

---

## Why another crypto library

Most cryptographic failures in production are not broken primitives. They are
*correct primitives used wrongly*: a reused GCM nonce, an unauthenticated CBC
mode, a password fed to a fast hash, a MAC compared with `==`.

Humans learn those rules from documentation. An autonomous agent cannot read
your prose and reliably act on it — so it guesses, and every guess is a chance
to ship something broken.

IronCrypto puts the rules in the same place as the code, as **data**:

```console
$ ic ontology show aes-256-gcm --json | jq '.constraints[0]'
{
  "consequence": "Reuse leaks the authentication subkey, allowing forgery of arbitrary messages, and XORs the two plaintexts together.",
  "id": "unique-nonce-per-key",
  "requirement": "Never reuse a (key, nonce) pair.",
  "severity": "critical"
}
```

An agent can refuse to emit code that violates a `critical` constraint. A
reviewer can diff the constraint set. A CI job can assert that nothing in the
codebase uses an algorithm the ontology marks `disallowed`.

### The property that matters most

Never substitute something the caller did not ask for. That has two halves, and
the first is refusing to trade a stated requirement for availability. The
default answers from CNSA 2.0 and never with a lattice scheme alone, and no
hybrid signature is approved, so under `--fips` it answers the strongest
approved signature, says that it is not quantum-safe, and says how to reach
CNSA 2.0 from there:

```console
$ ic recommend sign-data --fips
use: ecdsa-p384-sha384 (not quantum-safe)
  Not quantum-safe. ECDSA on P-384 with SHA-384, approved and CNSA 1.0's
  signature (Table II), is the strongest approved signature the registry has,
  and nothing weaker is offered. Shor's algorithm breaks it, so a future
  quantum computer could forge signatures that must still verify then.
  Neither hybrid signature is approved-mode: the ML-DSA-87 + ECDSA P-384
  composite, the CNSA 2.0 answer, is left out of FIPS answers and of an
  approved-only build, and the default never answers with ML-DSA-87 alone
  (no-lattice-alone). To reach CNSA 2.0, sign with ML-DSA-87 and with ECDSA
  P-384 and require both to verify. For ECDSA P-256, opt back with
  Policy::compat (ic recommend --compat).
  call: ic_ec::p384::EcdsaP384Sha384

considered and rejected:
  ml-dsa-87: CNSA 2.0's signature algorithm, but only beside a classical
    signature that must also verify. Alone it bets everything on Module-LWE
    and Module-SIS (no-lattice-alone). Sign with it and with ECDSA P-384, and
    require both.
  mldsa87-ecdsa-p384-sha512: The CNSA 2.0 answer, but not approved-mode: the
    composite construction (RFC 10073) is not a NIST-approved scheme.
  ecdsa-p256-sha256: Approved, but weaker than CNSA 1.0's P-384, so the CNSA
    2.0 ranking does not answer it; ask with --compat for it.
```

`--json` carries the flag as `"quantumSafe": false`, and the entry's
constraints, which this sample leaves out, add a serious one saying the same.
Ask for the earlier, classical ranking by name and it answers, still without
trading the requirement away:

```console
$ ic recommend sign-data --fips --compat
use: ecdsa-p256-sha256
  ECDSA P-256 is the approved signature scheme. This implementation derives its
  nonce per RFC 6979, so the usual ECDSA nonce-reuse failure cannot occur.
  call: ic_ec::p256::EcdsaP256Sha256

considered and rejected:
  ed25519: Not approved for the FIPS approved mode of operation.
  ml-dsa-65: Post-quantum and implemented, but larger and slower. Pass
    --post-quantum to choose it, and prefer a hybrid with the classical scheme
    over either alone.
  rsa-pss-sha256: Also approved, but slower and far larger at the same strength.
    Choose it only to meet an existing interface.
```

Ed25519 *is* implemented, *is* a signature scheme, and is faster. A library that
optimizes for "always return something" could have returned it, silently missing
the requirement the caller actually stated. Here it is passed over, and named,
so the caller can see the choice rather than infer it. And with no flags the
answer is the composite, ML-DSA-87 with ECDSA P-384: CNSA 2.0's signature,
never the lattice half alone.

The second half is refusing outright when nothing fits:

```rust
use ic_ontology::select::{recommend, Intent, NoRecommendation, Policy};

// No hash on offer is this quantum-resistant.
let outcome = recommend(
    Intent::HashData,
    Policy { min_classical_bits: 0, min_quantum_bits: 512, ..Policy::DEFAULT },
);
assert_eq!(outcome.unwrap_err(), NoRecommendation::NothingSatisfiesPolicy);
```

An honest "no" is worth more to an autonomous caller than a plausible "yes".

That second example used to be post-quantum key agreement, which was declined
because ML-KEM-768 was implemented and unverified. It is checked against NIST's
ACVP vectors now, so the request has a real answer and the example had to move
to one that still does not.

---

## Install

```toml
[dependencies]
ironcrypto = "0.12.0"
```

**0.12.0** adds FrodoKEM-640, FrodoKEM-976 and eFrodoKEM to `ic-frodokem`,
each reproducing all 100 of its designers' known-answer cases. Like
FrodoKEM-1344 they are not FIPS approved and are for use only in a hybrid
with an ECDH share; eFrodoKEM must not take 256 or more ciphertexts to one
public key. It fixes HKDF-SHA-384 leaving output on the stack in
unoptimised `no_std` builds without debug information. Experimental offline
cryptography -- a one-time-pad channel, seeded extraction and threshold
custody -- is in the source but compiled only with `--cfg ic_experimental`;
it has had no independent review and is not for real messages.

**0.11.0** added `ic_hash::Sha1Dc` for checking public data against existing
SHA-1 identifiers, including Git object IDs. It accepts streaming or one-shot
input and returns an error if it detects a collision. It is excluded from
approved-only builds and from algorithm recommendations.

**0.10.2** kept the 0.10.1 API and algorithm set. The four-limb Curve25519
field inversion (X25519 and Ed25519 on x86-64 with ADX) returned to a single
function for all ten rounds, so IronProof's chain proof applies to the
shipped code. Measured speed stayed the same. The ML-DSA residue test began
matching 32 bytes to avoid false positives from its own stack frame.

**0.10.1** was backwards-compatible with 0.10.0: it changed no API and added
no algorithm. P-521's AVX2 table scan and its four-lane AVX-512 IFMA scalar
multiplication began to move secrets only with instructions on Intel's list of
data-operand-independent timing instructions, where LLVM had chosen
`vmovsd`, floating-point shuffles and `vmovaps`, which are not on it; this
cost the IFMA scalar multiplication about 5%. Its changelog said that
the ChaCha20 keystream reuse fixed in 0.3.0 affects every release before it
(GHSA-g52v-8fc9-g87r).
**0.10.0** was **breaking** for code that matched `ic_hpke::Aead`
exhaustively: `Aead` became `#[non_exhaustive]` and gained `ExportOnly`
(`0xFFFF`). It added RFC 9180 `Kdf::Sha512` and the draft-ietf-hpke-hpke-06
one-stage `Kdf::Shake128` and `Kdf::Shake256` for the post-quantum/hybrid
suites (`ic_hpke::pq::Suite`), RFC 9180 export-only contexts across every
HPKE suite, ML-DSA-44/65/87 in `COSE_Sign1` (`ic_sig::cose`, RFC 9964), and
ML-DSA verification of RFC 3161 time-stamp tokens (`ic_sig::tsp`, RFC 9882).
It sped up SLH-DSA-SHAKE 4.5-7.6x on AVX-512 and 3.1-4.9x on AVX2 with
batched Keccak, and ML-DSA key generation and signing, ML-KEM encapsulation
and decapsulation, the X25519 ladder and P-256 on AVX-512 IFMA, RSA's IFMA
private operations and short-message ChaCha20-Poly1305 on x86-64; fixed
three dead-stack residue defects found on the Android x86-64 emulator (AES
counter mode and the HPKE context); and extended the compiled-code CT probes
to `1,229` checks across 9 targets plus 5 feature builds.
**0.9.0** was backwards-compatible with 0.8.0. It added the
`MLKEM768-P256` hybrid KEM (`ic_hpke::mlkem768_p256`,
draft-irtf-cfrg-concrete-hybrid-kems-04), extended `ic_hpke::pq`
(draft-ietf-hpke-pq-05) with `MLKEM768-P256`, `ML-KEM-768` and `ML-KEM-512`
plus HPKE PSK mode across all six post-quantum/hybrid suites, and added
RFC 9180 PSK, Auth and AuthPSK modes across the three DHKEM suites (`X25519`,
`P-256`, `P-384`). It also added FIPS 186-5 Appendix A.2.2 rejection-sampling
key generation with pairwise consistency tests on all six NIST prime-curve
types (`ic_ec`), `PreparedVerifyingKey` and `PreparedSigningKey` for
ML-DSA-44/65/87 (`ic_mldsa`), constant-time Base64url (`ic_core::codec`,
RFC 4648 section 5), `Zeroize for Json` and `parse_strict` (`ic_json`),
release dead-stack residue gates in `scripts/check.sh`, Android API 36.1
emulator verification across `x86_64` and translated `aarch64`, expanded
compiled-code CT probes (`1,121` checks across 9 targets plus 5 feature
builds), and broad x86-64/AVX2/AVX-512 IFMA/BMI2+ADX performance improvements
across AES-GCM, ML-KEM, SHA-3/SHAKE, SHA-512, HMAC-SHA-512/384, X25519,
Ed25519, Ed448/X448, and NIST P-256/P-384/P-521.
**0.8.0** was **breaking** for code that called the per-CPU AES kernel
modules `ic_cipher::aes::{portable, bitslice, x86, aarch64}` directly (now
crate-private; use `ic_cipher::{Aes128, Aes192, Aes256}`), or matches
`ic_ontology::Class` exhaustively (it gained `SignedMessage`). It added
HPKE with post-quantum and hybrid KEMs (`ic_hpke::pq`, draft-ietf-hpke-pq-05,
with `Suite::CNSA` over `MLKEM1024-P384` and the new `encrypt-to-public-key`
intent), finite-field Diffie-Hellman over the RFC 3526 MODP groups
(`ic_rsa::Modp2048` to `Modp8192`), an anti-replay datagram opener
(`ic_cipher::WindowedOpener`), `COSE_Sign1` signing and verification
(`ic_sig::cose`, RFC 9052), RFC 3161 time-stamp token verification with
C2PA `sigTst2` support (`ic_pkix::tsp`, `ic_sig::tsp`, `ic_sig::cose`),
allocation-free ML-DSA and signature-verification entry points
(`*_streamed`), and in-place keying (`Mac::new_in`, `Aead::new_in`,
`ic_core::WipedSlot`). It added RSA CRT exponent blinding, widened dead-stack
and register scrubbing (including the eight-block AVX2 ChaCha20 kernel,
ML-KEM prepared keys, AES-GCM nonces, HMAC, SHA-2 and HPKE) and compiled-code
constant-time coverage (whole NIST scalar multiplications, `PSTATE.DIT` on
ARMv8 AES key setup, and rejecting vector sign-mask moves), and sped up
x86-64 AES key expansion, AES-GCM key setup, SHA-256/512, stitched AVX2
ChaCha20-Poly1305, P-384 signing, ML-DSA verification, and AVX-512 IFMA
dual-CRT RSA-2048/3072/4096 private operations.
**0.7.0** was **breaking** for code that builds
`ic_ontology::Recommendation` with a struct literal (it gains a public
`strength` field, the answer's strength under the policy), matches
`ic_ontology::Relation` exhaustively (it gains `Combines`), compares
`rests_on` or `affected_by` sets for equality (every entry that rests on a
hardness assumption now also rests on `one-way-functions`), or matches the
ontology's standard id `draft-ietf-lamps-pq-composite-sigs-19` (now
`RFC 10073`); `ic-frodokem` was new. It added FrodoKEM-1344, SHAKE and AES (`ic-frodokem`), for use
only in a hybrid, and the three-way hybrid ML-KEM-1024 + FrodoKEM-1344-SHAKE
+ ECDH P-384 (`ic_hpke::mlkem1024_frodokem1344_p384`), which `recommend`
offers only where a policy rules out the smaller hybrids; hybrids that hold
while any component does; the `one-way-functions` assumption; ontology
entries for HQC, FN-DSA and Classic McEliece; and labelled application
signatures in `ic-ratchet`. With nothing excluded every `recommend` answer
is unchanged. It leaves fewer secrets on the stack: a register-only value
barrier (`ic_core::ct::value_barrier`) replaces `black_box` in `Choice`,
ML-DSA, ML-KEM, FrodoKEM, RSA and the NIST curves, and X25519, X448, ECDH,
ECDSA, EdDSA and RSA private operations scrub the stack they used in `std`
builds.
**0.6.0** was **breaking**: CNSA 2.0 became the default, so `recommend`,
`ic_drbg::Rng` and `ic_rustls::provider()` answer differently (the changelog
has the table); `ic_ontology::Policy` gained a `prefer` field, so add
`..Policy::DEFAULT` to a struct literal naming every field; and
`ic_sig::composite::sign` returns the length it wrote. `ic-ratchet` and
`ic-ffi` were new. It added the ML-DSA-87 + ECDSA P-384 composite signature
(draft-ietf-lamps-pq-composite-sigs-19, since published as RFC 10073), four
composite ML-KEM KEMs, HPKE over P-256, the SSH and X9.63 KDFs, OpenSSH's
ChaCha20-Poly1305, RSA keys up to 8192 bits, builds for iOS and Android, a C
ABI with JNI entry points (`ic-ffi`), and end-to-end messaging
(`ic-ratchet`: PQXDH and the Triple Ratchet), which has had no external
review and should not carry real messages until it has. It fixed RSA-OAEP
decryption, which accepted a ciphertext of 0, 1 or n - 1, and the x86-64
AES-NI block and mode kernels, which left copies of round keys on the stack
(AES-GCM's own path was unchanged).
**0.5.0** was **breaking** for code that builds `ic_ontology::Policy` with a
struct literal naming every field: it gained an `excluded` field, so add
`..Policy::DEFAULT`; `ic-xmss` was new. It added XMSS and XMSS^MT
verification, X448, the X-Wing and MLKEM1024-P384 hybrid KEMs, RSA-OAEP,
finite-field Diffie-Hellman over the RFC 7919 groups, AES-CCM, AES-SIV,
AES-OCB3 and AES-XTS, ECDSA and ECDH on secp256k1 and the Brainpool curves,
hybrid post-quantum groups, ECDSA P-521 and a session ticketer in
`ic-rustls`, and ML-DSA external mu, and made AES modes, ChaCha20-Poly1305,
BLAKE2, BLAKE3 and several curves faster. It also fixed `ic_mldsa` signing
under a semi-expanded private key whose `s1` or `s2` was out of range.
**0.4.0** was **breaking** for code that matches `ic_pkix`'s
`PrivateKeyInfo`, `PublicKeyInfo` or `KeyAlgorithm` exhaustively: each gained
an `Ed448` variant and became `#[non_exhaustive]`, so add a wildcard arm. It
added Ed448 signatures (RFC 8032), composite ML-DSA signatures with Ed25519
or Ed448 (draft-ietf-lamps-pq-composite-sigs-19, now RFC 10073), and password-encrypted
PKCS#8 keys under PBES2, and made ML-KEM key generation faster.
**0.3.2** was compatible with 0.3.1 and added no algorithm: ML-KEM's
Keccak calls run eight lanes wide on AVX-512, preparing a NIST-curve ECDH
public key takes one field inversion instead of four, and 25 new Kani
proofs cover ML-KEM's arithmetic and P-384's field addition, subtraction and
reduction. **0.3.1** made `ic-rustls` require rustls 0.23.46, which fixes
four rustls advisories (RUSTSEC-2026-0346 to -0349); it also cleared vector
registers and scrubbed dead stack after secret-handling code, added prepared
ECDH peer keys for the NIST curves and ARMv8 backends for SHA-2 and GHASH,
and made P-256, P-384, RSA, X25519, Ed25519, AES-GCM and short messages
faster on x86-64, with AVX-512 IFMA paths for the NIST curves.
**0.3.0 was a security release:** from 0.2.7 to 0.2.24, on CPUs with
AVX2, ChaCha20 could wrap its block counter and reuse keystream -- through
`chacha20_xor` with a starting counter near the top, or one
ChaCha20-Poly1305 message over 256 GiB. Use 0.3.0 or later if you use
ChaCha20. It was also **breaking**: hashes, XOFs and MACs return a `Result`
and refuse after a failed self-test, so add `?` where their output is used.
It added
OPAQUE, OPRFs, hashing to P-256, scrypt, bcrypt and yescrypt verification,
XChaCha20-Poly1305, passphrase sealing, BLAKE2s and BLAKE3, a build with
only the FIPS-approved algorithms, and faster AES-GCM, ChaCha20-Poly1305,
X25519, Ed25519, P-256, P-384, RSA and ML-KEM on x86-64.
**0.2.20 was a security release** too: from 0.2.5 to 0.2.19, Poly1305 -- and
so ChaCha20-Poly1305 -- could stop the process or compute a wrong tag on a
message a peer chooses. See [CHANGELOG.md](CHANGELOG.md).
`ironcrypto` is the facade and re-exports the rest; depend on the primitives
directly if you want a smaller graph:

```toml
[dependencies]
ic-cipher = "0.12.0"  # AES, ChaCha20, the AEADs
ic-hash = "0.12.0"    # SHA-2, SHA-3, SHAKE, BLAKE2, BLAKE3
ic-ec = "0.12.0"      # the NIST curves, X25519, Ed25519
ic-hpke = "0.12.0"    # HPKE, RFC 9180
ic-sig = "0.12.0"     # verify any signature over an X.509 public key
ic-lms = "0.12.0"     # verify HSS/LMS hash-based signatures
ic-xmss = "0.12.0"    # verify XMSS and XMSS^MT hash-based signatures
ic-slhdsa = "0.12.0"  # SLH-DSA, FIPS 205
```

```console
$ cargo install ic-cli --version 0.12.0  # the `ic` CLI and MCP server
```

**The facade was renamed in 0.2.8.** It was `iron-crypto`, imported as
`iron_crypto::`, and that package stays at 0.2.7 with no further releases.
Depend on `ironcrypto` and import `ironcrypto::`; nothing else changed.

The repository's release procedure requires recording a BIS/NSA notification
before publication. [docs/RELEASING.md](docs/RELEASING.md) describes the procedure,
and [docs/EXPORT.md](docs/EXPORT.md) its export considerations. The
[notification record](docs/export/notification.md) records each reported
submission and publication.

The [source repository](https://github.com/nervosys/IronCrypto) is public.

## Defaults

IronCrypto follows NSA's CNSA 2.0 profile by default, and falls back only to
another post-quantum hybrid. It never answers with classical key
establishment alone or with a lattice scheme alone. These are the defaults
from 0.6.0; 0.5.0 and earlier had classical ones (see the
[changelog](CHANGELOG.md), 0.6.0).

| job | default | post-quantum fallback |
|---|---|---|
| authenticated encryption | AES-256-GCM | ChaCha20-Poly1305, where a protocol defines it |
| hash | SHA-384 | SHA-512, under `--post-quantum` |
| MAC | HMAC-SHA-384 | HMAC-SHA-512 |
| key derivation | HKDF-SHA-384 | HKDF-SHA-512 |
| password hashing | PBKDF2-HMAC-SHA-512, 600 000 iterations or more | |
| random bits | HMAC\_DRBG over SHA-512 (`ic_drbg::Rng`) | |
| key agreement | MLKEM1024-P384 (`ic_hpke::mlkem1024_p384`); SecP384r1MLKEM1024 in TLS | X-Wing; X25519MLKEM768 in TLS |
| signatures | ML-DSA-87 + ECDSA P-384 composite (`ic_sig::composite`) | ML-DSA-87 + Ed448 composite; SLH-DSA, which rests on no lattice |
| end-to-end messaging (`ic_ratchet`) | the CNSA 2.0 suite: PQXDH with ML-KEM-1024 and P-384, the Triple Ratchet on SHA-512 and AES-256-GCM | the X25519 suite, for a peer without a P-384 identity, reported as the fallback |
| TLS servers (`ic_rustls::provider()`) | TLS 1.3, SecP384r1MLKEM1024, `TLS13_AES_256_GCM_SHA384`, ECDSA P-384 first | X25519MLKEM768, SecP256r1MLKEM768; ChaCha20-Poly1305 |
| TLS clients (`ic_rustls::client_provider()`) | the same | the same, then, flagged not quantum-safe, P-384, X25519, P-256 and a TLS 1.2 ECDHE + AEAD last resort |

- **`ic recommend`, `ic_ontology::select::recommend` and
  `ironcrypto::recommend`** answer from this table with no flags, and
  `--post-quantum` gives the same answers, except that hashing moves to
  SHA-512: the registry rates SHA-384 at 96 bits against a quantum adversary,
  under that policy's 128-bit floor. Password hashing is PBKDF2 over SHA-512
  because CNSA 2.0 names the SHA-2 family; Argon2id stays implemented.
- **Under `--fips`, or in an approved-only build,** the symmetric, hash,
  password and random answers stand. Neither hybrid is an approved-mode
  algorithm, so key agreement answers ECDH P-384 and signing ECDSA P-384
  with SHA-384, approved and CNSA 1.0's, flagged **not quantum-safe**
  (`"quantumSafe": false`), with how to reach CNSA 2.0: pair it with
  ML-KEM-1024 or ML-DSA-87. Nothing weaker than P-384 is answered;
  `--fips --compat` gives the earlier P-256 answers.
- **TLS** still *verifies* classical certificates and handshake signatures,
  for the public web PKI; signatures are not open to
  harvest-now-decrypt-later. Servers stay post-quantum only. Clients may
  connect to a server that offers no hybrid, or only TLS 1.2, because much of
  the public web does not yet: `client_provider()` offers classical groups
  (P-384, X25519, P-256) after the hybrids, and TLS 1.2 with ECDHE and
  AES-256-GCM or ChaCha20-Poly1305 as a last resort, never AES-128, CBC or
  RSA key transport. `ic_rustls::diagnostics::assess` reports after each
  handshake whether it reached the CNSA 2.0 choice, fell back to another
  hybrid, or was **not quantum-safe**, why, and what the peer can enable.
- **Opting out is by name.** `Policy::compat` (`ic recommend --compat`) gives
  the rankings from before, and `ic_rustls::compat_provider` the classical
  groups, AES-128 and TLS 1.2. `ic_rustls::cnsa2_provider` is the exclusive
  profile: SecP384r1MLKEM1024, `TLS13_AES_256_GCM_SHA384` and ECDSA P-384,
  nothing else.

This follows the profile; it is not a validation. **IronCrypto is not CMVP
validated.**

## Recommended deployment

For each job, the IronSecurity product that does it, and where each one
stands today. Each is one way to reach the CNSA 2.0 choices, not the only
one.

| job | product | status |
|---|---|---|
| primitives | IronCrypto | public; 0.12.0, with the CNSA 2.0 defaults above |
| TLS servers and clients | [IronSocketLayer](https://github.com/nervosys/IronSocketLayer), or rustls with `ic_rustls::provider()` | IronSocketLayer: public repository, v0.8.0 tagged; SecP384r1MLKEM1024 in its `cnsa-2` and `post-quantum-hybrid` profiles, not in its default. `ic-rustls`: part of IronCrypto |
| web stack | [SPINE](https://github.com/nervosys/SPINE) | public, v2.0.2; runs rustls with ring today and is being moved onto `ic-rustls`, CNSA 2.0 first |
| SSH | IronSecureShell | private repository, in development |
| S/MIME | IronSecureMail | private repository, in development |
| files and signatures | [IronPrivacyGuard](https://github.com/nervosys/IronPrivacyGuard) | public, v0.4.1 released |
| PKI | [IronPKI](https://github.com/nervosys/IronPKI) | public repository, v0.5.0 tagged |
| key custody | [IronKeys](https://github.com/nervosys/IronKeys) | public repository, v0.2.0 tagged |
| key agreement with module lattices ruled out | `ic-frodokem`, in IronCrypto: FrodoKEM-1344, inside the three-way hybrid `ic_hpke::mlkem1024_frodokem1344_p384` | 0.12.0; not FIPS approved, for use only in a hybrid with an ECDH share, and offered by `recommend` only where a policy rules out the smaller hybrids |
| end-to-end messaging | `ic-ratchet`, in IronCrypto | 0.12.0; not yet externally reviewed, and not to carry real messages until it is |
| mobile and other non-Rust callers | `ic-ffi`, in IronCrypto: a C ABI over ML-DSA-87, ECDSA P-384 and their composite, with JNI entry points | 0.12.0; its React Native module (`bindings/react-native/`) is unbuilt, untested and unpublished |
| browser | the web browser in **Interlinked**, our agentic-first desktop command center | in development; not available |
| VPN | **TUNDRA** | private, in development, not yet reviewed; its default suite is X25519 + ML-KEM-768 over RustCrypto, and it is being moved onto IronCrypto |

- **Browsers.** We ship no browser you can use today. For the servers
  browsers reach, terminate TLS with IronSocketLayer or `ic-rustls`. Current
  browsers offer X25519MLKEM768, so they get the post-quantum fallback;
  SecP384r1MLKEM1024 needs a client that offers it, such as IronSocketLayer,
  `ic-rustls` or OpenSSL 3.5 and later.
- **VPN.** The stack has no IPsec/IKE or WireGuard-compatible VPN. TUNDRA is
  its own secure transport, private and unreviewed.
- **When a connection falls back,** `ic_rustls::diagnostics` says what was
  negotiated, that the peer did not offer the CNSA 2.0 option, and what the
  peer can enable. It reports; it never changes what goes on the wire.

## Advisories and assessments

Six government documents on cryptography, one of them published in two
places, a platform vendor's requirements, research results and an expert
assessment bear on this library; several 0.5.0 and 0.6.0 changes respond to them.
[SECURITY.md](SECURITY.md) quotes each one and maps it, recommendation by
recommendation; this is the summary. Only documents about cryptography are
listed. Nothing here
claims that any of these documents endorses IronCrypto, or that IronCrypto
complies with any of them. **IronCrypto is not CMVP validated.**

**Government advisories** ([SECURITY.md](SECURITY.md#government-advisories)):

1. **NSA press release, 2026-12-02:** *NSA Advises Immediate Transition to
   Post-Quantum Cryptography to Protect National Security Systems*
   ([Article 4662430](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)).
2. **NSA Cybersecurity Advisory, 2026-12-01:** *Immediate Actions to Push Toward
   Post-Quantum* ([PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)).
   The site refuses automated retrieval; the owner supplied the PDF on
   2026-12-03, SHA-256
   `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`.
3. **ONCD, NSA and CISA joint statement, 2026-12-02:** *Joint Statement from
   ONCD, NSA, and CISA on Recent Advances in Cryptographic and Cybersecurity
   Capabilities* ([Article 4662453](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)).
   CISA published it the same day as *Joint Statement on Recent Advances in
   Cryptographic and Cybersecurity Capabilities*, subtitled *Importance of
   Coordination Across Industries to Protect our Digital Infrastructure and
   the American People*
   ([CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities));
   it cites Executive Order 14412 ("Securing the Nation Against Advanced
   Cryptographic Attacks").
4. **UK NCSC statement, 2026-12-02:** *NCSC advises urgent action on
   migration to post-quantum cryptography*
   ([news](https://www.ncsc.gov.uk/news/ncsc-advises-urgent-action-on-migration-to-post-quantum-cryptography)).
5. **UK NCSC blog, 2026-12-03:** *Cryptographic agility: part of your PQC
   migration*
   ([blog](https://www.ncsc.gov.uk/blogs/cryptographic-agility-part-of-your-pqc-migration)).
6. **NIST statement, 2026-12-03:** *NIST Statement on Implications of Recent
   Research on Cryptographic Security*
   ([NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)).

**Platform requirements** ([SECURITY.md](SECURITY.md#platform-requirements)):

1. **Microsoft, *PQC Requirements for UEFI Secure Boot on Windows Devices*,
   last updated 2026-11-24**
   ([Microsoft Learn](https://learn.microsoft.com/en-gb/windows-hardware/manufacture/desktop/pqc-uefi-secure-boot-requirements-windows-devices?view=windows-11)).

**Research results and assessment** ([SECURITY.md](SECURITY.md#research-results-and-expert-assessments)):

1. **Anthropic's four lattice papers, November 2026**, with their Lean 4
   formalization, pinned at anthropics/formal-math commit 487d559
   ([`lattices/README.md`](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/README.md)):
   *Galactic quasi-polynomial quantum algorithms for integral and module
   lattices*
   ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf));
   *Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE and
   GapSVP*
   ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/02-search-svp-to-sis-and-lwe.pdf));
   *A converse of the dual attack, and a quantum equivalence of SIVP and LWE
   at small noise rates*
   ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/03-converse-of-the-dual-attack.pdf));
   and *Public-key encryption from GapSVP within Õ(n), classically: an
   adaptive reduction to decision LWE in dimension kn with exponential
   modulus*
   ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/04-pke-from-gapsvp-classical.pdf)).
   Their README says: "The results are asymptotic, and the algorithms are not
   practical for the parameter sets of ML-KEM and ML-DSA."
2. **Cryptography Incident Review Group, *Initial Assessment of Anthropic's
   Findings on Lattice Cryptography*, 2026-11-30**
   ([statement](https://cirg.org/statements/1/),
   [archived](https://web.archive.org/web/20261130231515/https://cirg.org/statements/1/)).
3. **Neal Koblitz and Alfred J. Menezes, *A Riddle Wrapped in an Enigma*,
   Cryptology ePrint Archive 2015/1018**
   ([paper](https://eprint.iacr.org/2015/1018.pdf)), on the speculation about
   NSA, elliptic curves and the NIST curves' unexplained seeds. Only its
   abstract has been read; the PDF refuses automated retrieval.
4. **Anthropic, *Claude reveals ECDSA curve origins*, 2026-10-16**
   ([post](https://www.anthropic.com/research/ecdsa-curve-origins)): the NIST
   prime curves' seeds came from `lrand48` seeded with a Unix timestamp.

### How IronCrypto addresses each

| Document | What it asks, as it bears on a library | What IronCrypto does |
|---|---|---|
| NSA press release | That NSS owners and operators "prioritize implementation of Commercial National Security Algorithm Suite 2.0 (CNSA 2.0), identify quantum-vulnerable cryptographic dependencies and establish modernization plans"; among its actions, to "Prioritize quantum-resistant firmware signatures" and "Ensure systems support cryptographic agility". | `ic_ontology::profile::CNSA_2_0` lists the suite's algorithms: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512, LMS and XMSS, all implemented here (LMS and XMSS for verification only). `ic-lms` and, new in 0.5.0, `ic-xmss` verify the stateful hash-based signatures of SP 800-208; neither creates them. `ic sbom`, `ic ontology assumptions` and `ic ontology controls` describe every algorithm the library implements and the assumptions it rests on; inventorying a deployment is the deployer's work. Not CMVP validated, so not the "appropriately validated" product the release also asks for. ([mapping](SECURITY.md#the-press-releases-actions-and-what-this-library-provides)) |
| NSA Cybersecurity Advisory | Six actions. Those that bear on a library: "Inventory where cryptography is currently used", flagging "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA"; TLS 1.3 with "Enabling PQC settings where available", a hybrid "according to IETF RFC 10024 specifications", and "Removing all weaker elliptic-curve and deprecated DH options"; "RSA 3K or P-384 as the base size for roots"; "Re-sign software, firmware, and update packages using the new algorithms"; and "configure the product to exclusively use the approved cryptography profile. Do not leave non-PQC defaults in place." | `ic ontology list --json`, `ic sbom` and `ic profile cnsa-2.0` describe what the library implements and what CNSA 2.0 excludes. The default `ic_rustls::provider()` is TLS 1.3 with SecP384r1MLKEM1024 first, the two ML-KEM-768 hybrids as post-quantum fallbacks and no classical group, and `TLS13_AES_256_GCM_SHA384` first with no AES-128; `ic_rustls::cnsa2_provider` uses the CNSA 2.0 choices exclusively, and `compat_provider`, the classical opt-out, must be named. `ic recommend` answers from CNSA 2.0 with no flags. `ic_pkix::cert` issues certificates under ECDSA P-384 or ML-DSA-87, not under RSA. ML-DSA-87, ECDSA P-384 and SLH-DSA sign; LMS and XMSS only verify. **Gaps:** no RSA-signed certificate issuance, no LMS or XMSS signing, and no TLS codepoint yet for the ML-DSA-87 + ECDSA P-384 composite (`ic_sig::composite`), so TLS authenticates with ECDSA P-384. Inventory, server configuration, CAs, re-signing and live detection are the operator's. ([mapping](SECURITY.md#the-advisorys-six-actions-and-what-this-library-provides)) |
| ONCD/NSA/CISA joint statement (both copies) | Its assessment is that "recent SI advances do not present an immediate and widespread threat to that cryptography"; it calls on industry and government "to expeditiously upgrade our digital infrastructure". | Recorded in `Assumption::findings()` on `rsa`, `ec-discrete-log`, `ff-discrete-log`, `module-lwe` and `module-sis`, each with `reaches_implemented_parameters: false`. What the library offers toward that upgrade is in the CIRG row below. |
| UK NCSC statement | Work towards the NCSC's migration timelines, "with a particular focus on completing the highest priority actions by 1st January 2031"; meanwhile adopt "the NCSC’s recommendation PQC profiles for Transport Layer Security (TLS)" and understand "your cloud provider’s plans for PQC". | Timelines and cloud providers are the operator's. The NCSC's TLS profiles have not yet been compared with `ic-rustls`'s providers, so no match is claimed. ([mapping](SECURITY.md#the-ncscs-statement-and-blog-and-what-this-library-provides)) |
| UK NCSC blog | "Cryptographic agility is the ability to adopt new cryptographic algorithms, and to stop using weaker or deprecated ones, without disrupting operations." It asks for "standardised protocols that allow the negotiation of cryptographic algorithms" and "cryptographic libraries ... that can be updated to add and remove algorithms", and expects migration in "at least two steps". | Hybrid defaults are the first step; `cnsa2_provider` and `post_quantum_provider` offer no classical group, and classical choices are reached only by name. `ic_fips::disable_assumption` stops an assumption family at run time, `Policy::without` and `ic recommend --without` carry it into selection, and `--cfg ic_approved_only` removes unapproved algorithms at build time. ([mapping](SECURITY.md#the-ncscs-statement-and-blog-and-what-this-library-provides)) |
| NIST statement | "NIST has assessed the recent research results reported by Anthropic and remains confident in the security of our post-quantum cryptography standards." For organizations: "organizations should aggressively accelerate their planned transition to post quantum cryptography (PQC)". For NIST and the cryptography community: a re-evaluation of how long quantum-vulnerable algorithms stay adequate, with "a revised and more aggressive deprecation timeline" to come. | With no flags, key establishment and signatures answer post-quantum hybrids at category 5, and `ic_rustls::provider()` offers no classical group. The deprecation timeline is not yet published, so nothing claims to match it; classical choices are reached by name, or under the approved-only policy flagged not quantum-safe, and `ic_fips::disable_assumption` stops RSA, elliptic-curve or finite-field families at run time. Recorded in `Assumption::findings()`, dated 2026-12-03, on `module-lwe` and `module-sis` (the assessment) and on `rsa`, `ec-discrete-log` and `ff-discrete-log` (the deprecation timeline), each with `reaches_implemented_parameters: false`. ([mapping](SECURITY.md#nists-statement-and-what-this-library-provides)) |
| Microsoft Secure Boot requirements | Firmware must "plan to support MLDSA87-ECDSA-P384-SHA512 (OID 1.3.6.1.5.5.7.6.49)"; "Standalone ML-DSA support should not be treated as a substitute". Off by default in Windows 27H2, default targeted for the 2028 release cycle. | `ic_sig::composite` implements that composite under that OID, and it is `ic recommend sign-data`'s default. It cites RFC 10073, published from draft-19: its prefix, label and OIDs match, and all four of the RFC's Appendix E cases this library implements equal the vectors it is tested against (checked 2026-12-04). ECIT, multi-signed EFI images, TBS hashes and NVRAM are firmware's. ([mapping](SECURITY.md#platform-requirements)) |
| Anthropic's lattice papers | Results, not requests. Paper 1's authors state its algorithms are not practical for ML-KEM's and ML-DSA's parameter sets, whose ring degree is 256; its formalization proves its statements from degree 2^29 or 2^30. | Paper 1's result is recorded, with its bounds and sources, in `Assumption::findings()` on `module-lwe` and `module-sis`, and its NTRU result on `ntru`, each with `reaches_implemented_parameters: false`. Nothing implemented here is broken by it, and nothing implemented rests on NTRU lattices. |
| CIRG assessment | "We recommend continuing the transition to post-quantum cryptography." "We recommend that those adopting the current NIST standards choose the highest security level each application can support." "We also encourage hybrids that combine schemes based on different mathematical foundations", "and we recommend designing agile systems so that individual schemes can be replaced quickly if the need arises." | **Hybrids:** `ic recommend`, with no flags, answers key agreement with MLKEM1024-P384 (`ic_hpke::mlkem1024_p384`), with X-Wing (`ic_hpke::xwing`) as the post-quantum fallback, and signing with the ML-DSA-87 + ECDSA P-384 composite, with SLH-DSA as the alternative that rests on no lattice; under `--fips`, where neither hybrid is approved, it answers the P-384 scheme flagged not quantum-safe and says to run ML-KEM-1024 or ML-DSA-87 beside it. Every ML-KEM and ML-DSA entry carries the critical constraint `deploy-post-quantum-in-a-hybrid`, and the rule `no-lattice-alone` ("Never deploy ML-KEM or ML-DSA alone.") is in `ic rules`. `ic-rustls` offers RFC 10024's hybrid groups and no ML-KEM-only group. **Highest level:** post-quantum answers are at category 5, and ML-KEM-512 and -768, X-Wing, ML-DSA-44 and -65 and their composites carry `prefer-the-highest-security-level` (serious). **Agility:** `ic_fips::disable_assumption` refuses everything resting on one hardness assumption at run time, hybrids included unless at least two of their parts stand without it, one quantum-safe, and `Policy::without` and `ic recommend --without` carry that into selection. With Module-LWE excluded, key agreement answers ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384 (`ic_hpke::mlkem1024_frodokem1344_p384`), whose FrodoKEM rests on plain LWE, rather than nothing; it is not FIPS approved, and is not offered otherwise. ([mapping](SECURITY.md#research-results-and-expert-assessments)) |
| Koblitz and Menezes; Anthropic's curve-seed post | Background and a result, not requests. The post says "This is not a cryptographic break, new attack, or weakness in the ECDSA curves" and "There is no action to be taken". | An independent transcription of the post's recipe regenerated the P-256, P-384 and P-521 seeds, each matching NIST SP 800-186. Nothing changes; P-384 stays the classical half of the defaults. ([mapping](SECURITY.md#where-the-nist-curves-seeds-came-from)) |

### Beyond the advisories: built for agents

These documents ask a library for post-quantum algorithms, hybrids, the
highest security level, agility and a way to inventory what it uses.
IronCrypto also gives the agent writing the calling code the means to choose
and use them correctly, and refuses what it should not do:

- **An ontology with constraints and severities.** `ic ontology show <id>
  --json` gives an algorithm's exact parameter bounds and its rules, each
  `critical`, `serious` or `advisory`.
- **Recommendations with reasons.** `ic recommend <intent> --json` returns the
  choice, the reasoning, the rejected alternatives with reasons and the Rust
  path, and says `unavailable` rather than substituting.
- **A linter.** `ic lint`, and `crypto_lint` over MCP, name the rule a line of
  code breaks.
- **Rules sent on connect.** `ic_ontology::RULES`, printed by `ic rules`, is in
  the MCP server's instructions when a client connects, and a test checks that
  every rule is there.
- **Nonces chosen for the caller.** `ic_cipher::Sealer` draws each nonce and
  `Opener` refuses replays; `WindowedOpener` does so for datagrams, which
  arrive reordered, within an RFC 4303 anti-replay window. MCP's `crypto_seal`
  draws the nonce when it is
  omitted and refuses one passed in unless `protocol_nonce` is set.
- **Structured errors.** Every `ic_core::ErrorKind` has a stable id
  (`ErrorKind::id`), and `ic_ontology::errors` gives each one its meaning, the
  recovery, and whether a retry or different inputs could succeed.
- **Refusals, not silence.** RC4, RC2, IDEA, CAST5, SEED, DSA and P-192 are in
  the ontology as excluded, with reasons; none is implemented.
- **Self-tests that latch.** `ic_fips::initialize` runs the pre-operational
  self-tests (`TEST_COUNT` 170, known-answer and pairwise-consistency tests),
  and a failure latches the module in an error state that refuses service.
- **A compiled-code constant-time gate.** `scripts/check-ct.py` inspects the
  compiled probes on x86-64, aarch64, thumbv6m, thumbv7em and riscv32imac, and
  `scripts/check.sh` fails if a required target is absent.
- **Machine-checked kernels, through IronProof.** Functional proofs of many of
  the x86-64 `asm!` kernels, for every input inside each kernel's documented
  contract, solved by SMT solvers over a CPU-tested model of the instructions,
  not proof-checked and not of every kernel. Where a proved block is tied to
  the Rust that calls it, that tie is our reading of the call sites. The list,
  with what is not proved, is in
  [docs/GRAVIOLA.md](docs/GRAVIOLA.md#the-x86-64-assembly-through-ironproof).
- **Zero third-party dependencies**, enforced by `scripts/no-third-party.sh`.
- **Published vectors.** NIST CAVP and Project Wycheproof files are kept
  byte-exact under `testvectors/sources/`, their SHA-256 checked by the tests,
  with provenance in [docs/FIPS.md](docs/FIPS.md).

### Notifications

The release procedure ([docs/RELEASING.md](docs/RELEASING.md)) treats each
published version as an export, to be covered by a notification to BIS and the
NSA under 15 CFR §742.15(b) before it is published.
[docs/EXPORT.md](docs/EXPORT.md) has the notification text and its export
considerations, and the [notification record](docs/export/notification.md)
records, release by release, what the maintainer reported.

## Use

```rust
use ironcrypto::prelude::*;

fn main() -> Result<()> {
    // Ask what to use, rather than picking a name from memory.
    let choice = recommend(Intent::EncryptMessage, Policy::FIPS_APPROVED)
        .expect("this build provides AES-256-GCM");
    assert_eq!(choice.primary.id, "aes-256-gcm");
    assert_eq!(choice.primary.rust_path, "ic_cipher::Aes256Gcm");

    // Fresh key for this one-message example; Rng reseeds automatically.
    let mut rng = Rng::from_os()?;
    let mut key = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *key)?;

    // The sealer chooses every nonce -- a sender tag, then a counter -- and
    // the opener refuses replays and reordering.
    let mut tx = Sealer::<Aes256Gcm>::new(&*key, *b"c->s")?;
    let mut rx = Opener::<Aes256Gcm>::new(&*key, *b"c->s")?;
    let mut buf = *b"the payload";
    let mut tag = [0u8; 16];
    let nonce = tx.seal(b"context", &mut buf, &mut tag)?;
    rx.open(&nonce, b"context", &mut buf, &tag)?;
    assert_eq!(&buf, b"the payload");
    Ok(())
}
```

This example uses the default `std` feature for OS seeding. A sealer's counter
is unique only within that sealer: a key that outlives it -- across a restart,
or shared with a second sealer -- needs its counter persisted and restored with
`Sealer::resume`, or AES-256-GCM-SIV. A store that can be restored from a backup
or cloned should not persist a counter at all: `Sealer::derive` makes a new key
from a fresh salt each time it opens. Never reuse a `(key, nonce)` pair.

## Connect an agent

`ic mcp` is a Model Context Protocol server on stdio:

```jsonc
{
  "mcpServers": {
    "ironcrypto": { "command": "ic", "args": ["mcp"] }
  }
}
```

| tool | what it answers |
|---|---|
| `crypto_recommend` | "What should I use for X under constraints Y?" |
| `ontology_list` | "What algorithms serve this purpose?" |
| `ontology_show` | "What are the parameter bounds and failure modes?" |
| `ontology_errors` | "What does this error mean and can I retry?" |
| `crypto_capabilities` | "What can this build actually do?" |
| `crypto_profile` | "What does CNSA 2.0 permit, and what does it choose for this?" A named suite, not a strength floor |
| `crypto_rules` | "What must I never do, whichever algorithm I use?" Also sent in the server's instructions at connect time |
| `crypto_selftest` | "Is the module healthy?" |
| `crypto_digest` / `crypto_hmac` / `crypto_seal` / `crypto_open` / `crypto_random` | primitive operations; `crypto_seal` draws the nonce when none is given, and refuses one passed without `protocol_nonce: true` |
| `crypto_verify` | "Is this signature valid?" ECDSA, Ed25519, ML-DSA and RSA; an invalid signature is an answer, not an error |
| `crypto_derive` | HKDF, to turn a shared secret into a key |
| `crypto_lint` | "Does this code misuse the library?" Pattern checks for each rule; a finding can be wrong, and none is not proof |

---

## TLS

`ic-rustls` presents IronCrypto to [rustls](https://docs.rs/rustls) as a
`CryptoProvider`:

```rust,ignore
let roots = rustls::RootCertStore::empty();
let config = rustls::ClientConfig::builder_with_provider(ic_rustls::arc_provider())
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
# let _ = config;
# Ok::<(), rustls::Error>(())
```

Or `ic_rustls::provider().install_default()` once, for every rustls
configuration in the process.

| rustls slot | what IronCrypto supplies |
|---|---|
| AEAD | AES-256-GCM, then ChaCha20-Poly1305, TLS 1.3, by default; AES-128-GCM and TLS 1.2 as well in `compat_provider` |
| Hash | SHA-256, SHA-384 |
| MAC | HMAC-SHA256, HMAC-SHA384 |
| KDF | HKDF, as rustls's `HkdfUsingHmac` over the above |
| Signatures | ECDSA P-256/SHA-256, P-384/SHA-384 and P-521/SHA-512; Ed25519; RSA PKCS#1 v1.5 and PSS over SHA-256/384/512, 2048 to 8192 bits — all verified and produced |
| Hybrid key exchange (the default, TLS 1.3) | SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768 (RFC 10024), category 5 first |
| Key exchange | X25519, ECDH P-256, ECDH P-384, in `compat_provider` and `hybrid_preferred_provider` only |
| Session tickets | AES-256-GCM ticketer, keys from the OS-seeded DRBG, rotated (`ic_rustls::ticketer::Ticketer`) |
| Randomness | SP 800-90A HMAC\_DRBG over SHA-512, OS-seeded |

The default, `provider()`, follows CNSA 2.0 first: TLS 1.3 only,
SecP384r1MLKEM1024 first with X25519MLKEM768 and SecP256r1MLKEM768 as
post-quantum fallbacks and no classical group, and `TLS13_AES_256_GCM_SHA384`
then `TLS13_CHACHA20_POLY1305_SHA256`, with no AES-128. A peer that offers
only classical groups or only TLS 1.2 cannot connect to it. It still verifies
the classical certificates of the web PKI, and `ic_rustls::diagnostics::assess`
reports, as JSON if wanted, whether a handshake reached the CNSA 2.0 choice or
fell back and why. A rustls server follows the client's order, so a browser
that offers X25519MLKEM768 first gets X25519MLKEM768.

For the client side, `client_provider()` keeps that preference and adds a
last resort, because much of the public web offers no hybrid group yet:
P-384, X25519 and P-256 after the hybrids, and TLS 1.2 with ECDHE and
AES-256-GCM or ChaCha20-Poly1305 for a server without TLS 1.3. Each such
connection is reported `not-quantum-safe` by `diagnostics::assess`. It is
for clients only; servers run `provider()` and stay post-quantum only.

The other providers are chosen by name. `cnsa2_provider` offers the CNSA 2.0
choices and nothing else. `compat_provider` is the default from before:
X25519, P-256 and P-384, every suite, TLS 1.2. `post_quantum_provider` offers
only SecP384r1MLKEM1024; `hybrid_provider` adds the two ML-KEM-768 hybrids;
`hybrid_preferred_provider` puts all three ahead of the classical groups.
These take the ML-KEM implementation as a type parameter, `ic_mlkem::MlKem1024`
and `ic_mlkem::MlKem768`; the default uses `ic_mlkem`'s. ML-KEM alone is not
offered, nor ML-DSA in TLS: either would rest on lattices alone.

HKDF is rustls's own extract-and-expand over IronCrypto's HMAC rather than a
second HKDF written for the occasion — HKDF is a construction, HMAC is the
primitive — and the composition is checked against RFC 5869 appendix A.

It also signs, so it can run a server or present a client certificate and not
only authenticate one. `load_private_key` reads a PKCS#8 or a bare SEC1 EC key,
and a key on a curve the provider cannot *verify* is refused rather than loaded
— signing under a scheme this crate cannot check would advertise a capability
it cannot complete, and the handshake would then fail at the peer instead of
here, which is a much worse place to learn it. Signatures go out as the DER
`Ecdsa-Sig-Value` TLS carries, encoded by the same `ic-pkix` that decodes them
on the way in, so the two directions cannot drift apart. The round-trip test
signs with this crate and verifies with this crate's verifier — separate
modules, opposite `ic-pkix` calls — and both halves were mutation-checked:
handing back the fixed-width `r || s` instead of the DER, and choosing a scheme
that was never offered, each break it.

ChaCha20-Poly1305 is the default's second suite, and in `compat_provider` is
offered for both TLS versions, after the AES suites —
most hardware here has AES instructions, and on hardware that doesn't, having
it in the list at all is what keeps the connection alive. TLS 1.2 frames it
differently from AES-GCM, which is the part worth stating: RFC 7905 gives it
the TLS 1.3 nonce construction and sends no explicit nonce. Get that wrong and
records round-trip against this crate perfectly and interoperate with nothing,
so a test measures the record length against the plaintext rather than against
the encrypter's own promise, and pins that the two TLS 1.2 framings differ by
exactly those eight bytes.

RSA is verified and signed, which is what makes the provider usable against
the public web: most certificate chains out there are RSA, and TLS 1.3 needs
PSS for the handshake signature while the certificates themselves are
overwhelmingly PKCS#1 v1.5, so both paddings are required to authenticate one
connection. The public key algorithm is `rsaEncryption` throughout, including
for PSS — that is TLS's `rsa_pss_rsae_*`, a PSS signature made with an ordinary
RSA key.

Signing builds the key from its primes rather than from `n`, `e` and `d`, for
two reasons that happen to agree. `ic-rsa` then derives `d` and the CRT values
itself instead of reading the file's, so a file whose stored `dP`, `dQ` or
`qInv` contradict its primes cannot make the implementation compute a wrong
half and leak the factorization from one signature. It is also the only path
that can use the CRT at all — the `n`/`e`/`d` constructor yields a key carrying
no primes, which signs several times slower — so that one stays as a fallback
for keys that genuinely lack them. The modulus the file states is checked
against the one the primes produce; a key that disagrees is not the key the
certificate names.

One consequence worth stating plainly: **a modulus below 2048 bits is refused**,
so a chain with a 1024-bit key fails here and would pass against some other
providers. That isn't an oversight. `ic ontology show rsa-pkcs1-sha256`
marks `rsa-modulus-at-least-2048-bits` as `critical`, `ic-rsa` enforces it, and
a test pins the behaviour so it stays a decision on record rather than becoming
a mysterious handshake failure someone later "fixes".

QUIC packet and header protection are implemented for AES-GCM and
ChaCha20-Poly1305. Header masks are checked against RFC 9001 vectors, with a
separate test distinguishing long and short headers. Multipath QUIC is not
implemented.

Absent: the mismatched ECDSA pairings — a P-256
key signed with SHA-384, or the reverse. `ic-ec` has no such combination, and
assembling one inside the adapter, out of sight of that crate's vectors, would
be worse than declining the chain.

The record layer is where this crate's own risk lives: the cipher is already
checked against the GCM vectors, and none of that says whether a record is
*framed* right. Wrong additional data, a misplaced tag, a nonce built wrong from
the sequence number — each produces something that round-trips against itself
and interoperates with nothing. So the tests check framing: every single-bit
mutation across a whole record refused, replay at another sequence number
refused, and for TLS 1.2 the content type and version bound into the header.

## What's implemented

Most of what is below is checked against published test vectors — FIPS 180-4,
FIPS 197, FIPS 202, SP 800-38A/B/D, SP 800-90A, RFC
2104/4231/5869/7748/8032/8439/8452/9001/9106. Not all of it: RSA-PSS signing
is held by twenty NIST signatures at one key size, cSHAKE has five, and RSA PKCS#1 v1.5
signing, RSA-PSS verification, PBKDF2 and ECDH on P-384 and P-521 are held by
Project Wycheproof's test cases, which are not a standard's. Those rows are also
checked against independent reconstructions, and
[`docs/FIPS.md`](docs/FIPS.md) says which is which per algorithm rather than
leaving the stronger claim to stand for all of them.

| class | algorithms |
|---|---|
| Hashes | SHA-224/256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512, BLAKE2b, BLAKE2s, BLAKE3 (hash, keyed hash, key derivation, extendable output) |
| SP 800-185 | cSHAKE128/256, KMAC128/256, TupleHash128/256, ParallelHash128/256 |
| XOFs | SHAKE128, SHAKE256 |
| MACs | HMAC (SHA-2 and SHA-3), CMAC-AES-128/192/256, KMAC128/256, Poly1305 |
| Block ciphers | AES-128/192/256 |
| Modes | CBC, CTR, PKCS#7, AES Key Wrap (KW and KWP), AES-128/256-XTS for storage (SP 800-38E, IEEE 1619) |
| AEADs | AES-128/192/256-GCM, AES-128/192/256-CCM, ChaCha20-Poly1305, XChaCha20-Poly1305, AES-128/256-GCM-SIV, AES-SIV-256/384/512 (RFC 5297), AES-128/192/256-OCB3 (RFC 7253) |
| Post-quantum | ML-KEM-512, -768 and -1024 (FIPS 203), ML-DSA-44, -65 and -87 (FIPS 204), each ACVP-checked. SLH-DSA (FIPS 205), all twelve parameter sets, pure and pre-hash, ACVP-checked. Composite ML-DSA with Ed25519, Ed448 or ECDSA P-384 (RFC 10073), checked against its Appendix E vectors. Composite ML-KEM with ECDH on P-256, P-384 or P-521, among them id-MLKEM1024-ECDH-P384-SHA3-256 (`ic_hpke::composite_kem`), experimental: an IETF draft (draft-ietf-lamps-pq-composite-kem-23) checked against its vectors, whose SHA3-256 combiner CNSA 2.0 does not list. FrodoKEM-640, -976 and -1344 and eFrodoKEM at the same sizes, SHAKE and AES (`ic-frodokem`, draft-longa-cfrg-frodokem-04 (5 December 2026; implemented from -03, with which -04 agrees on every point the implementation depends on: see docs/FIPS.md)), checked against all 100 of the designers' known-answer cases for each of the twelve sets: not FIPS approved, for use only in a hybrid that includes an ECDH share, so `recommend` never offers it on its own. ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384 (`ic_hpke::mlkem1024_frodokem1344_p384`), IronCrypto's own three-way hybrid under an SP 800-227 combiner over SHA-512, its combiner and encapsulation checked against an independent transcription fed ACVP, KAT and Wycheproof component values: not FIPS approved, interoperating with nothing else, and offered by `recommend` only where a policy rules out the smaller hybrids, such as `--without module-lwe`, or by name; the defaults are unchanged |
| KDFs | HKDF, PBKDF2, SP 800-108 counter mode, scrypt, Argon2id/i/d at versions 1.3 and 1.0, with PHC strings for password storage, caller-provided memory, and lanes on threads -- what the `argon2` crate offers; bcrypt and yescrypt verification, and `ic_kdf::password` to verify any of these and move it to Argon2id |
| DRBGs | HMAC_DRBG, CTR_DRBG, plus an OS-seeded auto-reseeding `Rng` |
| Curves | P-256, P-384, and P-521 (ECDSA with RFC 6979 nonces, ECDH), secp256k1 and brainpoolP256r1, P384r1 and P512r1 (ECDSA, ECDH), X25519, X448, Ed25519, Ed448 |
| Secret sharing | Shamir over GF(2^8), k of n, for backing up a key; constant time, in the AES field |
| Passphrase sealing | a secret at rest under a passphrase, `ic_kdf::passphrase`: Argon2id and XChaCha20-Poly1305 in one versioned container whose header is authenticated, with a floor and a ceiling on the parameters; opens containers libsodium and the Argon2 reference code sealed |
| Oblivious PRFs | OPRF, VOPRF and POPRF (RFC 9497) over P-256 with SHA-256, and hashing to P-256 (RFC 9380) |
| Password authentication | OPAQUE-3DH (RFC 9807) over P-256: the server never sees the password; Argon2id or scrypt for stretching |
| Public-key encryption | HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256), DHKEM(P-256, HKDF-SHA256) or DHKEM(P-384, HKDF-SHA384) -- MLS suites 1, 2 and 7 -- and AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305, with the exporter; the recipient's private key may be held in hardware (`DhPrivate`) |
| RSA | RSASSA-PSS and PKCS#1 v1.5 over SHA-256/384/512; keys of 2048 to 8192 bits, generated in steps of 128; CRT private operations |
| Backends | portable, written constant-time; on x86-64 AES-NI, `PCLMULQDQ`, SHA-NI and AVX2, each behind runtime detection; on AArch64 the ARMv8 AES, `PMULL`, SHA-256 and SHA-512 instructions behind runtime detection and the off-by-default `aarch64-crypto` feature, run so far under QEMU only and not measured. On 32-bit RISC-V the curve and RSA arithmetic runs on 32-bit words, because the 64-bit form compiled to branches on secrets there; [SECURITY.md](SECURITY.md) has what was checked on which target |
| Encodings | DER and PEM for SubjectPublicKeyInfo, PKCS#8, SEC1, and ECDSA signatures |
| TLS and QUIC | a rustls `CryptoProvider`: TLS 1.2, TLS 1.3 and QUIC; AES-GCM and ChaCha20-Poly1305; ECDSA, Ed25519 and RSA, verified and produced; ECDH and X25519; HKDF and the TLS 1.2 PRF |

## What isn't — and why that's written down

The ontology records `planned` and `excluded` algorithms so queries can explain
why the registry does not offer them.

- **MD5, SHA-1 and Triple DES** — `excluded`, permanently. They are in the
  registry only so that a request for one resolves to a refusal with a reason,
  rather than to "unknown algorithm" and a search for some other crate.
  - **MD5**: collisions take seconds on a laptop.
  - **SHA-1**: chosen-prefix collisions are practical, so two different
    certificates or documents can be made to share a hash, and a signature on
    one is a signature on the other.
  - **Triple DES**: its 64-bit block allows practical collision attacks on
    long sessions (Sweet32), and SP 800-131A has disallowed it since 2024.

  Each entry carries a `critical` constraint and names its replacement:
  SHA-256 for the hashes, AES for the cipher. Offering a broken primitive mostly
  helps it get chosen by mistake, and an agent choosing from a list is the
  likeliest to make that mistake, so the list does not include them.

  `ic_hash::Sha1Dc` checks public data already named by SHA-1, such as Git
  objects. It returns the SHA-1 digest or refuses the input if the collision
  detector matches. The exclusions cover SHA-1 signatures, HMAC-SHA1 for
  TOTP, and PBKDF2-HMAC-SHA1.

  The registry marks SHA-1 `disallowed`, which is stricter than NIST is today.
  SP 800-131A disallows SHA-1 for generating digital signatures but still
  allows it for HMAC and key derivation, and for verifying existing
  signatures as legacy use. NIST has announced that it will withdraw SHA-1
  entirely by the end of 2030.
- **RC4, RC2, IDEA, CAST5, SEED, DSA and P-192** — `excluded`, and not
  planned. Other libraries offer them; this one answers a request for one with
  the reason it refuses. RC4's keystream is biased (RFC 7465 bans it from
  TLS); RC2, IDEA and CAST5 have 64-bit blocks, as Triple DES does; SEED is
  sound but adds nothing AES does not, with no hardware support and no NIST
  approval; FIPS 186-5 removed DSA; and P-192 gives 80-bit security, below
  SP 800-131A's 112.
- **HQC and FN-DSA (Falcon)** — `planned`, not implemented. Each is a
  post-quantum scheme resting on something other than the module lattices of
  ML-KEM and ML-DSA: HQC on quasi-cyclic syndrome decoding, FN-DSA on NTRU
  lattices (the `qc-syndrome-decoding` and `ntru` assumptions). NIST
  selected HQC as a backup for ML-KEM, but the FIPS for HQC and the one for
  FN-DSA are under development, with no draft published. Neither is FIPS
  approved, and `recommend` never offers one, not even as an answer to
  obtain elsewhere.
- **FrodoKEM** — implemented (`ic-frodokem`), all twelve sets: FrodoKEM-640,
  -976 and -1344 and the ephemeral eFrodoKEM at the same sizes, each with
  SHAKE and with AES, vector-tested against the designers' known-answer
  files, and not FIPS approved. It rests on plain LWE (the `lwe`
  assumption); it is in an ISO amendment according to its designers, and
  NIST did not select it. It belongs only in a hybrid that includes a
  classical (ECDH) share, so `recommend` never offers any set on its own; it
  offers the hybrid that carries FrodoKEM-1344-SHAKE, ML-KEM-1024 +
  FrodoKEM-1344-SHAKE + ECDH P-384, only where a policy rules out
  MLKEM1024-P384 and X-Wing (with Module-LWE excluded, for instance), and
  never by default. FrodoKEM-640 is at category 1, and eFrodoKEM must not be
  used for 2^8 or more ciphertexts to one public key.
- **Classic McEliece** — `excluded`, and not planned. NIST no longer considers
  it in its process, and BSI's note of 2026-09-29 says it "should currently no
  longer be used in new developments or when planning new cryptographic
  applications". It rests on `goppa-decoding`.
- **Offline emergency cryptography** is experimental, and built only with
  `RUSTFLAGS="--cfg ic_experimental"`. See the
  [NERVOSYS resilience checklist](docs/RESILIENCE.md) for the physical
  entropy, pre-distribution and trusted counter assumptions. The normal
  recommendation path never offers the channel components.
- **Blowfish, the Salsa20/8 core and HChaCha20** — `excluded` as primitives
  of their own. Each is implemented only inside something else: Blowfish in
  bcrypt verification, Salsa20/8 in scrypt and yescrypt, HChaCha20 in
  XChaCha20-Poly1305. Blowfish's 64-bit block rules it out for data.
- **RSA encryption** — not offered at all. RSAES-PKCS1-v1_5 is a Bleichenbacher
  oracle waiting to happen, and key transport is better served by ECDH. RSA
  *signatures* are implemented, because certificate chains are made of them.
- **ARMv8 crypto extensions** — AES, `PMULL` GHASH, SHA-256 and SHA-512,
  implemented behind the off-by-default `aarch64-crypto` feature. Local checks
  cross-compile them for `aarch64-apple-darwin`, and each kernel's structure is
  checked against a software model of the instructions on every host — which
  is what caught the AES decryption key schedule being wrong.
  `scripts/test-aarch64.sh` executes them under QEMU user-mode emulation,
  against the portable code and the vector suites; that is execution, not
  hardware, and says nothing about speed. Their compiled code is in the
  constant-time gate on `aarch64-unknown-linux-gnu`. CI defines a native ARM64 job that
  runs the same tests, blocked with the rest of CI.
- **X.509 certificate parsing** — out of scope. Names, validity, extensions, and
  path validation are a far larger surface than key encoding, and a partial
  implementation is worse than none. Keys and signatures do parse: hand the
  `SubjectPublicKeyInfo` from any X.509 parser to `ic_pkix::PublicKeyInfo`.
  *Issuing* certificates is in scope, for one profile -- a CA and the leaves it
  signs, with basic constraints, key usage, extended key usage, alternative
  names (DNS names, IP addresses and URIs) and key identifiers -- in
  `ic_pkix::cert`, and so is *writing* the PKCS#10 request a key holder sends
  to ask for one, in `ic_pkix::csr`. Writing only what it chooses to is a
  small surface, and every certificate and request it writes for Ed25519 and
  ML-DSA is checked byte for byte against OpenSSL's. Reading a request, the
  CA's side, is parsing, and is IronPKI's.
### Timing

```sh
ic timing                      # all targets
ic timing ct-verify --iterations 200000
ic timing mldsa-rounding --iterations 100000
ic timing mlkem-compress --iterations 100000
```

A dudect-style leakage detector: two input classes interleaved at random, then
Welch's t-test on the timings. It is a tool, not a gating test — timing needs a
quiet machine, and a test that fails when a laptop indexes its disk teaches
people to ignore failures.

It ships with a **positive control**, a deliberately early-exiting comparison
that must show leakage. A detector that has never detected anything proves
nothing; if the control is quiet, the report says every other result in the run
is meaningless.

A null result means *this run found no evidence on this machine*. That is not a
proof of constant time, and the output says so rather than printing a tick.

The recorded [host diagnostics](docs/timing/2026-09-29-host/README.md) ran under
heavy CPU load. Quiet-host repetition and Cortex-M/RISC-V hardware timing
measurements remain outstanding.

### Compiled-code checks

`python scripts/check-ct.py` checks fifty-one fixed-size probes on each of its nine targets (x86-64 Linux and Android,
Cortex-M0, Cortex-M4, RISC-V, and AArch64 Linux, Android, iOS and the iOS simulator), forty-nine more on both 64-bit
architectures, seven more on AArch64 alone for
its ARMv8 AES, `PMULL` GHASH, SHA-256 and SHA-512 backends, and 224 more
on x86-64 alone for its
Curve25519, P-256, P-384 and P-521 assembly, AVX-512 IFMA point
formulas, window reads and conversions (including 8-lane dual Ed25519 `mul_base` and 4-lane P-521 scalar multiplication), prepared key window reads, the
MULX/ADX multiplications' doublings in place and per-digit additions, Ed25519's MULX/ADX table reads (and the AVX2 radix-32 read inside its additions, with its digit recoding) and X25519's doubling, its divsteps inversions, its
AVX-512 ChaCha20 and AVX2 Poly1305 kernels, the short-message two-block AVX2 ChaCha20, radix-2^64 Poly1305 and SHA-NI HMAC-SHA256 kernels, RSA's table read and its
MULX/ADX, AVX-512 IFMA and portable Montgomery products, RSA's whole
AVX-512 IFMA exponentiation at 1024 and 2048 bits, the AES-NI and VAES-256
AES-GCM loops, RSA's MULX/ADX squaring, its 1024-bit, 1536-bit and Karatsuba
2048-bit kernels, its AVX2 table reads, and the short-message ChaCha20, Poly1305 and
HMAC-SHA256 kernels: **1,229 gating
probe/target checks** over nine targets (324 on each of the two x86-64 targets, 107 on each of the four AArch64 targets, Linux, Android and the two iOS ones, and 51 on each of the three 32-bit targets), plus 5 x86-64 feature-build checks. It rejects
branches, integer division and calls it cannot follow in the selected core,
ML-DSA, ML-KEM, Ed25519 scalar, Curve25519 and P-256 field and scalar operations. On the 32-bit targets the
P-256 Montgomery loop stays rolled; its counter branches, and a constant-length
`memset` on RISC-V, are excused by rules about the surrounding instructions,
each capped at the count that was read, and Cortex-M0's runtime multiply is
disassembled from the toolchain and checked like a probe. On x86-64 the RSA
products' loops over the width, and the window reads' loops over their sixteen
entries, and the AES-GCM loops over their groups, are excused by a rule that finds each loop in
the control-flow graph and accepts a branch only where it exits or closes the
loop on a counter stepped by constants, in the probes named, up to the
count read in each; on AArch64 a rule of the same shape excuses the GHASH
and SHA-2 loops over blocks.
The full local gate and CI run the checker. These checks cover the compiled
probes, not whole algorithms, memory-access timing or every caller context;
[CONSTANT_TIME.md](docs/CONSTANT_TIME.md) gives the rules and limits.

### Supply chain

```sh
ic sbom > bom.json      # CycloneDX 1.5
```

Deliberately deterministic: no timestamp, no random serial number, so two runs
over identical source produce byte-identical documents and anyone can
regenerate and diff it. A bill of materials you cannot reproduce is one you have
to trust. The component list is checked against the workspace manifest by a
test, so a crate added without being listed fails the build — an SBOM that
quietly omits a component is worse than none, since completeness is its entire
purpose.

It describes the *source*, not a particular binary. Establishing that a binary
came from this source needs a reproducible build pipeline, which `T1195.001`
records as an open gap rather than papering over.

### Security frameworks

The same machinery, applied to the frameworks people are audited against:

```sh
ic ontology controls --framework cwe      # weakness classes
ic ontology controls --framework attack   # MITRE ATT&CK techniques
ic ontology controls --framework cmmc     # CMMC 2.0 practices
ic ontology controls --framework sp800-53 # NIST SP 800-53 Rev. 5 controls
ic ontology control SC.L2-3.13.11
```

Agents get the same through the `crypto_controls` MCP tool.

**Read this before quoting any of it.** CMMC `SC.L2-3.13.11` requires
FIPS-*validated* cryptography. IronCrypto has no CMVP certificate, so that
practice is **not satisfied**, and no amount of correctness evidence changes
it — validation is a process with a laboratory and a certificate number, not a
property of source code. The summary line names unsatisfied controls
explicitly rather than leaving them to be filtered out, the MCP response carries
`fips_validated: false` as its own field, and tests assert both stay that way.
A compliance view that can be quoted without its gaps is worse than none.

On CVE: a library does not comply with CVE — CVEs are instances, and what an
implementation can do is avoid the weakness classes they belong to, which is
what the CWE entries cover. The other half is supply chain, and there
every crate implementing an algorithm depends on nothing outside this
workspace, so no advisory against another crate can apply to it. That claim is
narrow on purpose and says nothing about defects in IronCrypto's own code.

One crate is outside it. `ic-rustls` implements rustls's traits and so depends
on rustls, which brings six crates with it — `rustls-pki-types`,
`rustls-webpki`, `subtle`, `untrusted`, `once_cell` and `zeroize`, seven in
all. Anything depending on `ic-rustls` inherits their advisories, and nothing
else here does. `scripts/no-third-party.sh` enforces both halves: it lists by
name what rustls may bring, so that set cannot grow unnoticed, and it checks
every other crate individually rather than looking at the workspace as a whole
— which is what lets the narrower claim still mean something.

Those seven are also held to a floor. `scripts/advisories.sh` pins each to the
version that fixed what is known against it — rustls to 0.23.45 for
RUSTSEC-2026-0285, rustls-webpki to 0.103.15, the version in use, above the
0.103.13 that fixed RUSTSEC-2026-0104 — and fails
the build below it, so a downgrade into a known vulnerability cannot pass
quietly. It runs on every commit and needs no network, because it compares
compiled versions against a table rather than fetching a database. The table
carries the date it was last reviewed, since a floor can only go stale in one
direction and no check learns that by itself. When `cargo audit` is installed,
the script runs it too and fails on a vulnerability in a crate the build
compiles. A database that cannot be fetched is only a warning, so a slow remote
service does not break the gate, and a known vulnerability does.

**A scanner will count more than seven.** `cargo audit`, Dependabot and most
SCA tools read `Cargo.lock`, which lists what the resolver considered rather
than what the compiler builds — eighteen packages here are never compiled,
`ring` among them, an optional dependency of rustls that no feature in this
workspace enables. `cargo tree -i ring` returns nothing. So a report of 44
dependencies is not wrong about the lock file and is not describing what ships;
`SECURITY.md` says how to tell the two apart before acting on a finding.

`SECURITY.md` has the disclosure process.

### The standards knowledgebase

The registry says what algorithms exist. `ic_ontology::standards` says what
*documents* define them and what those documents require:

```sh
ic ontology standards                    # every document, with status
ic ontology standard "FIPS 203"          # one document and its obligations
ic ontology requirements --state unmet   # the conformance view
ic ontology requirements --algorithm ml-kem-768
```

Agents get the same through the `crypto_standard` and `crypto_requirements`
MCP tools.

It is coupled to the code rather than merely filed beside it. A requirement
marked met names a file and a symbol, and the tests check both exist — rename
the function and the knowledgebase fails the build instead of going quietly out
of date. Every document a registry entry cites must be described, and every
document described must be cited or say why not, so neither list can drift from
the other. An algorithm the library offers cannot rest solely on a withdrawn
document.

A met requirement means the code does what the document asks, as far as the
tests can show. It does not mean a laboratory has agreed, and nothing here
claims otherwise — see `has("fips-validated")`, which returns `false`.

```console
$ ic capabilities
  [x] no-std
  [x] zero-dependencies
  [x] constant-time-symmetric
  [x] hardware-acceleration      # on this machine; portable elsewhere
  [ ] fips-validated
  [x] post-quantum
  [x] approved-asymmetric
  [x] tls-provider
  [x] c-abi
  [x] key-encoding
```

---

## Supplying test vectors

An `experimental` entry needs independent verification. For algorithms
already supported by a vector loader, supplying a matching ACVP or RFC file
under `testvectors/` enables the corresponding test.

ML-KEM-768 and
ML-DSA-65 were `experimental` until NIST's published ACVP vectors were dropped
in — 105 cases across key generation, encapsulation and signing. AES-GCM-SIV
followed, on RFC 8452 appendix C's 50 cases. Every case in each set rather than
a selection, and no code changed for any of them.

**Three entries are experimental.** The offline channel's one-time pad,
Wegman-Carter MAC and Toeplitz extractor have property and construction
tests. They still need independent review and interoperability evidence.
See [the checklist and limitations](docs/RESILIENCE.md).

`testvectors/README.md` has the format, the field names, and `jq` recipes for
converting ACVP output.

## Honest limits

**This is not a CMVP-validated module.** [FIPS.md](docs/FIPS.md) describes what
is implemented (approved-mode policy, pre-operational self-tests, 170 algorithm
self-tests (96 in an approved-only build), a latching error state, service indicators) and what
validation would still require. `ic capabilities` reports
`fips-validated: false` and will keep reporting it until a certificate exists.

**Approved mode refuses only what it is asked about** — unless the build
leaves the rest out. `ic_fips::check` and `guarded` refuse a non-approved
algorithm in approved mode; a direct call to one is not refused. Build with
`--cfg ic_approved_only` (in `RUSTFLAGS` and `RUSTDOCFLAGS`) and every
algorithm approved mode does not permit is left out of the build, so a call to
one does not compile, the ontology reports it `excluded`, the module comes up
in approved mode and cannot leave it, and nothing that can refuse runs before
`ic_fips::initialize` has passed the self-tests. An Ed25519 key, which arrives as data,
is refused at run time. [FIPS.md](docs/FIPS.md#a-build-with-only-the-approved-algorithms)
lists what goes. It is still not a validated module.

**Throughput depends on the CPU, and the library tells you which case you are
in.** On x86-64 with AES-NI and `PCLMULQDQ` the accelerated backend is selected
automatically; on AArch64 the ARMv8 AES and `PMULL` backends are, when the
`aarch64-crypto` feature is on. Everywhere else — ARM without that feature,
RISC-V, WebAssembly, any bare-metal target — AES falls back to the portable path, which computes its S-box algebraically
and multiplies GHASH bit by bit so that neither indexes memory with a secret.
That closes the cache-timing channel table-driven AES leaves open, and it is
slow:

| | portable | accelerated |
|---|---|---|
| AES-256, raw blocks | ~1.5 MiB/s | ~11 GiB/s (AES-NI) |
| AES-256-GCM | ~1 MiB/s | ~23 GiB/s (VAES + VPCLMULQDQ, AVX-512); ~12 GiB/s (the same on 256-bit registers); ~6 GiB/s (AES-NI + PCLMULQDQ) |
| ChaCha20-Poly1305 | ~0.4 GiB/s | ~3 GiB/s (AVX-512F keystream, AVX2 Poly1305); ~1.5 GiB/s (AVX2, before the Poly1305 lanes) |
| SHA-256 | ~0.3 GiB/s | ~2.3 GiB/s (SHA-NI) |

Indicative figures from a Ryzen 9 9900X, moving by a factor of two between runs
with clocks, load and build profile — orders of magnitude, not benchmarks.

### How that compares

These are historical developer-machine comparisons from `bench/` against
RustCrypto and dalek, using the same buffers and the best of nine runs. They
have not been rerun for 0.2.24 and are not performance guarantees. Shared-machine
interference caused substantial variation between runs.

| operation | historical comparison against RustCrypto/dalek |
|---|---|
| P-256 public key | **~3.2x faster** |
| ECDSA P-256, sign | **~2.6x faster** |
| AES-256-GCM | **~2.5x faster** |
| ECDSA P-256, verify | **~1.5x faster** |
| X25519 agreement | **~1.3x faster** |
| AES-256 blocks, AES-NI | **~1.25x faster** |
| Ed25519, sign | **~1.17x faster** |
| SHA3-256 | **~1.05x faster** |
| AES-256 blocks, portable | level |
| ECDH P-256 | level |
| ChaCha20-Poly1305 | level |
| SHA-256 | level |
| HMAC-SHA256 | level |
| HMAC-SHA256, 200 bytes | ~1.15x slower |
| SHA-512 | ~1.1x slower |
| Ed25519, verify | ~1.25x slower |

The portable AES row is against RustCrypto's *software* AES, which is fixsliced
and is the like-for-like comparison; against AES-NI it is ~133x, which measures
the instruction set rather than the implementation.

ECDH P-256 was 2.5x behind until 0.2.1, when arbitrary-point multiplication
moved from a bit-at-a-time ladder to four-bit windows -- the method RustCrypto
uses, which is why it now lands either side of parity rather than ahead.
Public-key derivation had been skipping the generator table altogether, a
multiplication of the generator by the ladder while signing used the table;
nothing compared it against anything, which is why these two rows exist now.

Signing and public-key derivation moved from ~2.0x and ~2.2x after the
generator table's accumulator changed, after 0.2.4, from Jacobian coordinates to
homogeneous projective ones with Renes, Costello and Batina's complete
addition. Jacobian addition is not complete, so it had been computing an
addition and a doubling and selecting one, and the table does 65 additions to
four doublings. Moving *every* point to the complete formulas was tried first
and measured slower overall, since their doubling costs more and ECDH is four
doublings per addition; so the table uses them and nothing else does.

AES-256-GCM was 1.4x ahead until GHASH, measured on its own, turned out to be
three quarters of the time: it reduced every product and passed each one back
through memory. Eight products summed and reduced once took it from 2.6 to 6.6
GiB/s, and the AEAD from 1.8 to 3.1. Counter mode then got a kernel of its own
-- counters built in place, keystream XORed from registers, one call per
message rather than one per eight blocks -- and the AEAD reached 4.1.
After 0.2.24 the two passes became one: `H` and its powers are computed per
key rather than per call, and GHASH of each group of ciphertext runs between
the AES rounds of the next. Where the CPU has VAES and VPCLMULQDQ the kernel
works on 256- or 512-bit registers, and AES-256-GCM sealing measured 25 GB/s
at 4 MiB and 1.15 GB/s at 64 bytes, against Graviola 0.4.1's 17 and 0.8 on
the same machine.

Short HMAC is the one row still behind that wiping explains. RustCrypto's
`hmac` does not zeroize by default; this library wipes both SHA-256 states and
the padded key on every tag. Over 200 bytes that is most of the remaining
difference, and it is a price this library pays on purpose. It was 3.5x behind
ring in an IronSocketLayer measurement until SHA-256 stopped sending buffered
and final blocks past SHA-NI.

Historical SHA-512 best-of-nine measurements put that row at 1.07 to 1.09x
behind, while earlier medians straddled parity. Small differences require
controlled, repeated comparisons that clear the observed noise.

The more recent [focused ECDH diagnostics](docs/benchmarks/2026-09-30-ecdh/README.md)
retain twenty alternating pairs per run. The ranges overlap under heavy load,
so they support parity within the observed noise. IronCrypto also validates
the SEC1 peer per call while RustCrypto receives a pre-parsed peer; these are
API comparisons, not a before/after measurement of a source change.

**Finding where the time went mattered more than optimising.** Every figure that
moved did so because a measurement contradicted the obvious explanation, and in
several cases the obvious explanation was tested and disproved first.

SHA3-256 was assumed to need a faster permutation; timed alone the permutation
was already ahead, and the cost was in `absorb`, walking the input a byte at a
time. SHA-512 was assumed to need a vectorised schedule, and vectorising the
schedule made it *slower* -- AVX2 has no 64-bit rotate; what pays is
interleaving it into the rounds, which are a latency chain with idle issue
slots. The portable AES was assumed to need a better S-box, and it needed
bitslicing. Ed25519 was assumed to need faster field arithmetic, and our field
arithmetic was never the problem: point addition is 1.11x faster than dalek's
and decompression 1.37x faster. It was doing more work with it, in three places:

- **Scalar reduction was long division.** `reduce_wide` walked 512 bits,
  shifting a nine-limb accumulator and conditionally subtracting `L` at each
  one -- some fifteen thousand operations, three of them per signature. `L` is
  `2^252 + c` with `c` only 125 bits, so a limb above `2^252` folds down
  multiplied by `c`'s six digits instead.
- **Additions took their right-hand side in the wrong form.** Every table here
  holds points only in order to add them, so they now store `(Y+X, Y-X, Z,
  2d·T)`: four multiplications instead of nine, three when `Z` is one.
- **Doublings computed a coordinate nothing read.** A doubling reads `X`, `Y`
  and `Z` and never `T`, so on the way to another doubling the fourth
  multiplication producing `T` was wasted.

Together those took signing from 1.6x behind dalek to ahead of it, and the
double-scalar multiplication from 2715 field multiplications to about 2300.

**Verification is the row still behind, and it is behind evenly.** Timing a
scalar with a single bit set against a dense one separates the doublings from
the additions, and doing each scalar alone separates the two tables. Every
piece lands in the same narrow band: the chain of doublings is 1.09x behind,
the additions against the eight-entry table 1.16x, the additions against the
basepoint table 1.11x.

There is no one slow step left to find. The operation counts match dalek's,
the coordinate systems match, the window widths match, and a doubling issues
the same 135 multiply instructions either way -- four squarings of fifteen
products and three multiplications of twenty-five. What differs is how much
else is in the instruction stream competing with the multiplier for issue
slots, and six rounds of trying to reduce it have each either done nothing or
made it worse: three arrangements of the carry (the one here is the best of
them, confirmed by instruction count and by measurement), dalek's own term
ordering, a narrower basepoint window, fusing the conversion into the
addition, and inlining the point operations.

An AVX2 field backend was built far enough to measure -- a four-wide multiply
is real, 24.35ns against 43.83ns for four scalar ones -- and not kept, because
77% of a doubling is its multiplications and the other 23% becomes lane
shuffles rather than disappearing. `crates/ic-ec/src/field.rs` records that
and the four other things tried against this gap that made it worse.

What closed it, on x86-64, was two backends selected at run time with the
portable field as fallback and reference: four 64-bit limbs on `MULX` and
`ADX`, each group operation one assembly block, and where the CPU has
AVX-512 IFMA, four field elements at once -- an Edwards point is four
coordinates and its formulas multiply four at a time. `ic-ec` gave up its
`forbid(unsafe_code)` for them: it is `deny` now, allowed in `fe64` and
`f51x4` alone, every block with its safety argument. On a Ryzen 9 9900X,
against Graviola 0.4.1 in the same process, X25519 agreement went from 1.7x
behind to ahead, Ed25519 signing from 2x behind to ahead, and verification
from 1.6x behind to ahead; `CHANGELOG.md` has the figures, and
`ic_ec::curve25519_backend()` says which backend is live.

`Ed25519VerifyKey` holds a decompressed public key, the way `Ed25519Key` holds
a derived one for signing. Recovering the point is a field exponentiation, and
a caller verifying more than one signature against a key should not pay it
twice; `Ed25519::verify` still takes bytes and builds one per call.

### Where the acceleration comes from

| primitive | how it is accelerated |
|---|---|
| AES | AES-NI, and ARMv8 crypto extensions behind a feature |
| GHASH | `PCLMULQDQ`, eight blocks per group, summed unreduced and reduced once; `PMULL` the same way, behind the ARM feature |
| SHA-256 | SHA-NI; ARMv8 `SHA256H`/`SHA256H2` behind the ARM feature |
| SHA-512 | ARMv8 `SHA512H`/`SHA512H2` behind the ARM feature; on x86-64, AVX2 for the message schedule |
| ChaCha20 | AVX-512F, sixteen blocks at a time; AVX2, eight |
| Poly1305 | AVX2, four lanes of four blocks per step; elsewhere four blocks per group, reducing once instead of four times |
| RSA exponentiation | AVX-512 IFMA in radix 2^52 for 1024-, 1536- and 2048-bit moduli (every RSA prime here, and an RSA-2048 modulus); `MULX`/`ADCX`/`ADOX` for the other products; a fixed four-bit window everywhere |
| X25519, Ed25519 | four-limb field on `MULX`/`ADX`; four field elements at once on AVX-512 IFMA |
| P-256, P-384 scalar multiplication (ECDH, prepared keys, signing's `k * G`) | field on `MULX`/`ADX`; on AVX-512 IFMA, four field products at once in 256-bit lanes (radix 2^52 for P-256, 2^48 for P-384), each point formula one generated block of assembly (`scripts/gen_nist_ifma.py`) |

Each is selected by runtime detection with the portable path as fallback, each
is differentially tested against that portable path, and each reports which
backend is live — a published vector passes whichever path runs, so it cannot
tell you the backend executed at all.

`bench/` holds the harness. It is excluded from the workspace, because
comparing against RustCrypto means depending on it and the library's own
dependency graph stays empty:

```sh
cd bench
cargo run --release -- hw
RUSTFLAGS="--cfg aes_force_soft" cargo run --release -- soft
```

This is why `recommend` asks the CPU rather than assuming: without AES
instructions it steers you to ChaCha20-Poly1305, and with them it picks
AES-256-GCM, which is then the faster of the two.
`ic_ontology::runtime::backend()` reports which backend is live.

The accelerated paths are not independently trusted — they are differentially
tested against the portable ones, block for block, and the portable ones are
validated against the FIPS 197, SP 800-38A, and GCM specification vectors.

**This code has not been independently audited.** It is correct against its
test vectors; that is not the same as being reviewed by cryptographers. See
[SECURITY.md](SECURITY.md).

### How this compares

Against aws-lc-rs, BoringSSL, and OpenSSL, IronCrypto leads on portability
(no dependencies in any algorithm crate, no C toolchain, genuine bare-metal
`no_std`) and on the
agent-facing ontology, which none of them has. With the NIST curves and RSA
signatures in place it covers the algorithms most deployments actually reach
for, post-quantum included. It still trails on RSA encryption, on X.509
certificate handling, and — decisively — on validation status. Pick
accordingly, and note that the ontology will tell you which case you are in
without your having to read this paragraph.

---

## Docs

| document | what is in it |
|---|---|
| [ONTOLOGY.md](docs/ONTOLOGY.md) | the vocabulary, the query model, the export formats |
| [FIPS.md](docs/FIPS.md) | what is implemented, what validation would require |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | crate layout and design decisions |
| [CHANGELOG.md](CHANGELOG.md) | what changed between releases |
| [AGENTS.md](AGENTS.md) | instructions for agents working in this repo |
| [SECURITY.md](SECURITY.md) | threat model, side-channel posture, reporting |
| [CONSTANT_TIME.md](docs/CONSTANT_TIME.md) | compiled probes, target coverage and limits |
| [CTGRIND.md](docs/CTGRIND.md) | secret-dependence under Valgrind, against Graviola too |
| [PROOFS.md](docs/PROOFS.md) | what Kani proves, and what it does not |
| [GRAVIOLA.md](docs/GRAVIOLA.md) | this library against Graviola: speed, proofs, side channels, misuse, agents |
| [bench/README.md](bench/README.md) | benchmark reproduction and controlled comparisons |
| [RELEASING.md](docs/RELEASING.md) | why nothing goes public before the export notification |
| [EXPORT.md](docs/EXPORT.md) | that notification, ready to send, and what to record |
| [FFI.md](docs/FFI.md) | the C ABI for mobile and other non-Rust callers, and its React Native skeleton |

## Test

```console
$ cargo test --workspace
$ cargo build -p ironcrypto --no-default-features --target thumbv7em-none-eabihf
$ cargo clippy --workspace --all-targets
$ bash scripts/check.sh
```

The full gate also checks formatting, dependencies, advisory floors and
cross-target builds. Install its targets first:

```console
$ rustup target add x86_64-unknown-linux-gnu thumbv6m-none-eabi thumbv7em-none-eabihf riscv32imac-unknown-none-elf wasm32-unknown-unknown x86_64-unknown-none aarch64-apple-darwin aarch64-unknown-linux-gnu
```

The compiled-code checker requires Python 3 and builds with its own pinned
compiler: run `rustup toolchain install` in `scripts/ct-audit` for it and its
targets (docs/CONSTANT_TIME.md). `bash scripts/check.sh --quick`
skips cross-target checks. Cross-compilation does not run code on an embedded
board.

## License

IronCrypto is dual-licensed:

- **[AGPL-3.0-or-later](LICENSE)** for open-source use. Note that the network
  clause has real reach for a crypto library: linking this into a service that
  terminates TLS, signs tokens, or encrypts customer data makes that service a
  derivative work.
- **[Commercial](LICENSE-COMMERCIAL.md)** for proprietary, embedded, or SaaS use
  without AGPL obligations. Contact licensing@nervosys.ai.

Contributions require agreement to the [CLA](CLA.md); see
[CONTRIBUTING.md](CONTRIBUTING.md).

Neither license is a statement about cryptographic assurance: there is no CMVP
certificate and no independent audit. See [docs/FIPS.md](docs/FIPS.md) and
[SECURITY.md](SECURITY.md).
