# Updated notification for 0.7.0: the text printed, reported sent

The text of an updated notification under 15 CFR §742.15(b), drafted by this
agent on 2026-12-04 for IronCrypto 0.7.0 and re-checked on 2026-12-05 against
the integrated tree, local `master` at `0c89c1c` (pushed later that day as
part of `9c5b6d7..234cd73`), whose manifests still read 0.6.0. It was printed
in full for the maintainer on 2026-12-05 ("Print the export notice"). Before
that print, two corrections were made to the draft: composite ML-DSA cites
RFC 10073, as the tree does, with a line under "Changes" saying so, and one
item was re-wrapped. The maintainer then wrote "Sent" and, asked, said it went
out as printed, with version 0.7.0 and both of the clauses they had been asked
to decide kept: the three-way hybrid described as "a construction published in
the source", and the ISO/IEC 18033-2 sentence attributed to FrodoKEM's
authors.

**This is the text as printed, with its blanks, not the message as sent**:
the contact fields and the date of the previous notification are the
maintainer's to fill in and are not inferred here. The bracketed "[to be
confirmed by the maintainer]" after the version is as printed; the maintainer
confirmed 0.7.0. Whether and when it was sent, and to whom, is recorded in
`docs/export/notification.md` only as the maintainer reports it.

After `0c89c1c`, two commits were made on `master` before the push:
`101f90b`, a register-only value barrier in `ic-core` applied to ML-DSA's
rounding, and `234cd73`, a stack scrub after X25519. Neither adds a package,
an algorithm or a public cryptographic function to those listed.

`docs/EXPORT.md` is left as it was.

## Why an update

The next release adds one package and new cryptographic functionality. What it
changes:

- **A new location.** It adds one package, `ic-frodokem`, so there are now
  twenty-six crates.io packages. Every workspace member inherits the
  workspace's `publish = true`, so all twenty-six will be on crates.io. The
  GitHub repository is unchanged.
- **New cryptographic functionality:**
  - **FrodoKEM-1344**, in the new package `ic-frodokem`: the salted
    FrodoKEM-1344-SHAKE and FrodoKEM-1344-AES variants of
    draft-longa-cfrg-frodokem-03, with key generation, encapsulation and
    decapsulation. A key-encapsulation mechanism based on plain
    (unstructured) learning with errors. The ontology entry gives it category
    5 (strength 256 bits classical and quantum). Public key 21,520 bytes,
    secret key 43,088, ciphertext 21,696, shared secret 32. The public matrix
    is generated with SHAKE128 (SHAKE variant) or AES-128 (AES variant), and
    hashing uses SHAKE256. eFrodoKEM, FrodoKEM-640 and FrodoKEM-976 are not
    implemented. Re-exported as `ironcrypto::frodokem`.
  - **A three-way hybrid KEM** in
    `ic-hpke`, `ic_hpke::mlkem1024_frodokem1344_p384`: ML-KEM-1024,
    FrodoKEM-1344-SHAKE and ECDH on P-384, combined by the key combiner of
    NIST SP 800-227 section 4.6.2, realised as SP 800-56C Rev. 2's one-step
    key derivation with SHA-512 and a 256-bit output. Encapsulation key
    23,185 bytes, ciphertext 23,361, decapsulation key 43,200, shared secret
    32. The module says it is IronCrypto's own construction: no standard or
    draft defines this combination, its encodings or its label. It uses only
    primitives listed in the notice.
- **A new interface with no new primitive.** In `ic-ratchet`,
  `Identity::sign_labelled` and `IdentityPublic::verify_labelled`: an
  application's own messages signed with a messaging identity key, under the
  suite's existing signature (ECDSA P-384 with SHA-384, or Ed25519), behind a
  prefix and a length-prefixed label of 1 to 255 bytes.
- **No change in kind:**
  - Ontology entries for post-quantum schemes that are **not implemented**:
    HQC, FrodoKEM-640, FrodoKEM-976 and eFrodoKEM, and FN-DSA (Falcon), each
    `planned`; Classic McEliece, `excluded`. With them, four hardness
    assumptions (`ntru`, `lwe`, `qc-syndrome-decoding`, `goppa-decoding`) and
    three NIST reports in the standards knowledgebase. They answer a request
    by name with a status and a reason and add no functionality, as the
    refusal entries in 0.5.0 did.
  - The ontology's modelling of hybrids (`combines`, `survives`, `stands`,
    `strength_under`), and what `recommend` and the assumption-disabling
    switch do with it. `recommend` never offers FrodoKEM on its own.
  - Self-tests (`TEST_COUNT` 145; 89 in the approved-only build),
    constant-time probes, `Zeroize` for `[u16]`, documentation and tests.
  - Tests only: further Ed25519 tests found by mutation testing, and a
    test-only ML-DSA NTT reference file with a test pinning the AVX2 NTT
    driver's source. NIST's statement of 2026-12-03 is recorded in the
    ontology's notes on the lattice and classical assumptions.
  - Lint attributes on eight constants for the 1.87 toolchain, with no change
    to generated code, and documentation fixes (`followups-0.7`).

The text below is complete in itself apart from its blanks and the version,
marked "[to be confirmed by the maintainer]", which must be resolved before
sending.

---

**To:** `crypt@bis.doc.gov`, `enc@nsa.gov`
**Subject:** `Updated notification of publicly available encryption source code — 15 CFR 742.15(b) — IronCrypto`

```text
To the Bureau of Industry and Security and the ENC Encryption Request
Coordinator:

This updates a previous notification under 15 CFR 742.15(b) concerning
IronCrypto, to give its complete current set of internet locations and
cryptographic functionality as of version 0.7.0 [to be confirmed by the
maintainer].

SUBMITTER
  Entity:          Nervosys
  Contact:         <name>, <title>
  Email:           <address that will remain monitored>
  Telephone:       <number>
  Postal address:  <address>

PREVIOUS NOTIFICATION
  Sent:            <date of the most recent notification>

ITEM
  Name:            IronCrypto
  Version:         0.7.0 [to be confirmed by the maintainer]
  Description:     An open-source cryptographic library written in Rust,
                   distributed as source code, with a command-line tool.
  Classification:  ECCN 5D002 (encryption source code)
  Licence:         AGPL-3.0-or-later, with a separate commercial option

INTERNET LOCATIONS
  Source repository:
    https://github.com/nervosys/IronCrypto

  Source packages on crates.io, the Rust package registry:
    https://crates.io/crates/ironcrypto
    https://crates.io/crates/ic-core
    https://crates.io/crates/ic-hash
    https://crates.io/crates/ic-mac
    https://crates.io/crates/ic-cipher
    https://crates.io/crates/ic-kdf
    https://crates.io/crates/ic-drbg
    https://crates.io/crates/ic-ec
    https://crates.io/crates/ic-rsa
    https://crates.io/crates/ic-mlkem
    https://crates.io/crates/ic-frodokem
    https://crates.io/crates/ic-mldsa
    https://crates.io/crates/ic-slhdsa
    https://crates.io/crates/ic-lms
    https://crates.io/crates/ic-xmss
    https://crates.io/crates/ic-sig
    https://crates.io/crates/ic-hpke
    https://crates.io/crates/ic-ratchet
    https://crates.io/crates/ic-pkix
    https://crates.io/crates/ic-rustls
    https://crates.io/crates/ic-ffi
    https://crates.io/crates/ic-fips
    https://crates.io/crates/ic-ontology
    https://crates.io/crates/ic-json
    https://crates.io/crates/ic-vectors
    https://crates.io/crates/ic-cli

  These are the twenty-five packages and the repository of the previous
  notification, and one location is added: the package ic-frodokem.

  The source code is publicly available at these locations without
  restriction on access and without charge.

CHANGES SINCE THE PREVIOUS NOTIFICATION
  Added since version 0.6.0:
    - FrodoKEM-1344, a post-quantum key-encapsulation mechanism based on
      plain learning with errors, in its salted FrodoKEM-1344-SHAKE and
      FrodoKEM-1344-AES variants, as specified in the public IETF
      Internet-Draft draft-longa-cfrg-frodokem-03, whose authors state that
      it is aligned with ISO/IEC 18033-2:2006/Amd 2:2026. Key generation,
      encapsulation and decapsulation, at NIST security category 5, with a
      21,520-byte public key, a 21,696-byte ciphertext and a 32-byte shared
      secret, in the new package ic-frodokem. It uses SHAKE128 or AES-128 to
      generate its public matrix and SHAKE256 to hash, both already listed.
    - A hybrid key-encapsulation mechanism of ML-KEM-1024,
      FrodoKEM-1344-SHAKE and ECDH P-384, whose three shared secrets are
      combined by the key combiner of NIST SP 800-227 section 4.6.2, using
      the one-step key derivation of SP 800-56C Rev. 2 with SHA-512, in the
      package ic-hpke. The combination is IronCrypto's own, published in its
      source. It uses only primitives listed here.
    - The composite ML-DSA signatures listed below now cite RFC 10073,
      published from draft-ietf-lamps-pq-composite-sigs-19 with no change
      to their encodings. This adds no new primitive.
    - In the messaging package ic-ratchet, signatures by an application on
      its own messages with a messaging identity key, under the signature
      algorithms that package already used (ECDSA P-384 with SHA-384, or
      Ed25519). This adds no new primitive.

CRYPTOGRAPHIC FUNCTIONALITY
  IronCrypto implements published algorithms only. It contains no
  proprietary or unpublished cryptographic functionality. Most are
  specified in standards. The rest are specified in public documents:
  XChaCha20-Poly1305, SSH's chacha20-poly1305@openssh.com, FrodoKEM, the
  composite ML-KEM KEMs and the X-Wing and MLKEM1024-P384 hybrid KEMs in
  IETF Internet-Drafts; PQXDH, the Double
  Ratchet with its Sparse Post-Quantum and Triple Ratchets, and the ML-KEM
  Braid in Signal's published specifications; BLAKE3 in its authors'
  specification; bcrypt in a paper (USENIX, 1999), on the Blowfish cipher
  of another (Fast Software Encryption, 1993); yescrypt, used only to
  verify existing password hashes, in its authors' published reference
  implementation; the messaging package's sealed-sender and
  device-provisioning constructions, in that package's published source;
  and the hybrid KEM of ML-KEM-1024, FrodoKEM-1344-SHAKE and ECDH P-384, in
  the published source of the package ic-hpke. These constructions combine
  only algorithms listed here.

    Block cipher and modes   AES-128/192/256 (FIPS 197); CBC, CTR (SP 800-38A);
                             XTS-AES-128 and XTS-AES-256, for storage
                             (SP 800-38E, IEEE 1619-2018);
                             AES Key Wrap and KWP (RFC 3394, RFC 5649)
    AEAD                     AES-GCM (SP 800-38D); AES-GCM-SIV (RFC 8452);
                             AES-CCM (SP 800-38C, RFC 3610), AES-SIV
                             (RFC 5297) and AES-OCB3 (RFC 7253), each with
                             AES-128, AES-192 or AES-256;
                             ChaCha20-Poly1305 (RFC 8439);
                             XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03);
                             chacha20-poly1305@openssh.com, SSH's packet
                             cipher from ChaCha20 and Poly1305
                             (draft-ietf-sshm-chacha20-poly1305-04)
    Hashes and XOFs          SHA-2 family (FIPS 180-4); SHA-3 and SHAKE
                             (FIPS 202); cSHAKE, KMAC, TupleHash,
                             ParallelHash (SP 800-185); BLAKE2b and
                             BLAKE2s (RFC 7693); BLAKE3
    MACs                     HMAC (FIPS 198-1); CMAC (SP 800-38B);
                             KMAC (SP 800-185); Poly1305 (RFC 8439)
    Key derivation           HKDF (RFC 5869); PBKDF2 (SP 800-132);
                             SP 800-108 counter mode; the SSH KDF
                             (RFC 4253 section 7.2) and the ANSI X9.63 KDF,
                             each over SHA-224, SHA-256, SHA-384 or SHA-512
                             (SP 800-135 Rev. 1); scrypt (RFC 7914);
                             Argon2 (RFC 9106, and version 1.0 of the
                             Argon2 specification); verification of
                             bcrypt and yescrypt password hashes
    Passphrase encryption    Argon2id with XChaCha20-Poly1305, in a
                             container format published in the source;
                             encrypted PKCS#8 private keys under PBES2
                             with PBKDF2-HMAC-SHA-256 and AES-256-CBC
                             (RFC 8018, RFC 5958)
    Random bit generation    HMAC_DRBG and CTR_DRBG (SP 800-90A)
    Public key               ECDSA and ECDH over P-256, P-384, P-521
                             (FIPS 186-5, SP 800-56A, RFC 6979);
                             ECDSA and ECDH over secp256k1 (SEC 2) and
                             brainpoolP256r1, brainpoolP384r1 and
                             brainpoolP512r1 (RFC 5639);
                             X25519 and X448 (RFC 7748); Ed25519 and Ed448
                             (RFC 8032);
                             RSA PKCS#1 v1.5 and PSS with moduli of 2048 to
                             8192 bits (FIPS 186-5, RFC 8017);
                             finite-field Diffie-Hellman over the RFC 7919
                             groups ffdhe2048 to ffdhe8192 (SP 800-56A)
    Public-key encryption    HPKE base mode (RFC 9180) with DHKEM(X25519,
                             HKDF-SHA256), DHKEM(P-256, HKDF-SHA256) or
                             DHKEM(P-384, HKDF-SHA384), and AES-128-GCM,
                             AES-256-GCM or ChaCha20-Poly1305;
                             RSA-OAEP with SHA-256, SHA-384 or SHA-512, with
                             moduli of 2048 to 8192 bits, for key transport
                             (RFC 8017)
    Post-quantum             ML-KEM-512, ML-KEM-768, ML-KEM-1024 (FIPS 203);
                             FrodoKEM-1344-SHAKE and FrodoKEM-1344-AES
                             (draft-longa-cfrg-frodokem-03);
                             ML-DSA-44, ML-DSA-65, ML-DSA-87 (FIPS 204);
                             SLH-DSA, all twelve parameter sets, pure and
                             pre-hash (FIPS 205);
                             HSS/LMS signature verification (RFC 8554,
                             RFC 9858, SP 800-208);
                             XMSS and XMSS^MT signature verification
                             (RFC 8391, SP 800-208);
                             composite ML-DSA signatures, ML-DSA-44 or
                             ML-DSA-65 with Ed25519 and SHA-512, ML-DSA-87
                             with Ed448 and SHAKE256, and ML-DSA-87 with
                             ECDSA P-384 and SHA-512 (RFC 10073);
                             hybrid KEMs X-Wing, ML-KEM-768 with X25519 and
                             SHA3-256 (draft-connolly-cfrg-xwing-kem-11), and
                             MLKEM1024-P384, ML-KEM-1024 with ECDH P-384 and
                             SHA3-256 (draft-irtf-cfrg-concrete-hybrid-kems-04);
                             composite KEMs, ML-KEM-768 with ECDH P-256 or
                             P-384 and ML-KEM-1024 with ECDH P-384 or P-521,
                             each with SHA3-256
                             (draft-ietf-lamps-pq-composite-kem-23);
                             a hybrid KEM of ML-KEM-1024,
                             FrodoKEM-1344-SHAKE and ECDH P-384, under the
                             SP 800-227 key combiner with the SP 800-56C
                             Rev. 2 one-step key derivation over SHA-512, a
                             construction published in the source
    Messaging protocols      PQXDH key agreement with ML-KEM-1024; the
                             Double Ratchet with header encryption, its
                             Sparse Post-Quantum Ratchet, and the Triple
                             Ratchet over the ML-KEM Braid (Signal's
                             published PQXDH, Double Ratchet and ML-KEM
                             Braid specifications, with deviations
                             documented in the source); sealed sender and
                             device provisioning, constructions published
                             in the source. Two suites: ECDH P-384, ECDSA
                             P-384 with SHA-384, SHA-512 and AES-256-GCM,
                             with sealed sender over MLKEM1024-P384; or
                             X25519, Ed25519, SHA-256 and
                             ChaCha20-Poly1305, with sealed sender over
                             X-Wing. Only primitives listed above are
                             used.
    Oblivious PRFs           OPRF, VOPRF, POPRF over P-256 (RFC 9497);
                             hashing to curves (RFC 9380)
    Password authentication  OPAQUE-3DH over P-256 (RFC 9807)
    Secret sharing           Shamir's scheme over GF(2^8)
    Protocol adapter         Record and packet protection for TLS 1.2, TLS 1.3
                             and QUIC (RFC 5288, 5869, 7905, 8446, 9001), as a
                             provider for the rustls library; hybrid key
                             exchange in TLS 1.3 over X25519MLKEM768,
                             SecP256r1MLKEM768 and SecP384r1MLKEM1024
                             (RFC 10024); ECDSA P-521 with SHA-512
                             signatures; session-ticket encryption under
                             AES-256-GCM
    Foreign-function         A C-language interface, with optional Java
    interface                Native Interface entry points, over ML-DSA-87,
                             ECDSA P-384 with SHA-384 and their composite
                             signature above; it calls the functions above
                             and implements no cryptography of its own
    Encodings                DER and PEM for public and private keys and
                             signatures (RFC 5280, 5480, 5915, 5958, 7468);
                             X.509 certificate issuance (RFC 5280) for
                             certificates signed with the algorithms above;
                             PKCS#10 certification requests (RFC 2986)

  IronCrypto is not FIPS 140-3 validated and holds no CMVP certificate. The
  standards above are cited to identify the algorithms implemented, not to
  claim validation.

<name>
<title>, Nervosys
<date>
```

## Checked against

Not part of the message. Checked on 2026-12-04 with `git show`, `git log`,
`git diff` and read-only `cat` of uncommitted files only: no build, no cargo,
no network, and no change to any worktree.

### Sources

- **Format, wording and the carried-over table:** `docs/export/update-0.6.0-as-printed.md`
  and `update-0.5.0-as-printed.md`, and the 0.5.0 and 0.6.0 sections of
  `docs/export/notification.md`, all at `9c5b6d7`.
  The cover lines, the regulation citation (15 CFR 742.15(b)), the
  classification line, the licence line, the publicly-available sentence
  and the closing statement on validation are copied word for word from the
  0.6.0 text. Nothing was added to them.
- **The package list:** the `members` of the workspace `Cargo.toml` at
  `46ee4ee` (then the head of `pq-diversity`). It lists
  twenty-six, the twenty-five of the 0.6.0 notice and `crates/ic-frodokem`.
  `crates/` at `46ee4ee` holds the same twenty-six directories, and every
  manifest has `publish.workspace = true`, with the workspace at
  `publish = true`. `ic-frodokem` is placed after `ic-mlkem`, as in the
  workspace order. `CHANGELOG.md` at `46ee4ee` says "All twenty-six crates".
  The other two branches add no package.
- **The URLs:** written out one per line, where the 0.6.0 text gave
  `https://crates.io/crates/<name>` once and then the names, because this
  brief asked for every package URL. Revert to the compact form if
  preferred. None of the crates.io URLs was fetched, and
  `crates.io/crates/ic-frodokem` will not exist until the first publish.
- **FrodoKEM:** `975fc80` (message and stat); `crates/ic-frodokem/src/lib.rs`,
  `kem.rs` (sizes asserted at compile time: 21,520, 43,088, 21,696; shared
  secret 32), `matrix.rs` (AES-128 generator, section 6.7.1), `Cargo.toml`
  (depends on `ic-core`, `ic-hash` and `ic-cipher` only), and the registry
  entries `frodokem-1344-shake` and `frodokem-1344-aes` ("at category 5",
  `Strength { classical: 256, quantum: 256 }`, SHAKE128 or AES-128 for the
  matrix, `built-on` SHAKE256), all at `46ee4ee`. "Category 5" is the
  ontology's statement. The crate's own source does not use the word.
  eFrodoKEM, FrodoKEM-640 and -976 not provided: the crate head says so.
- **Not implemented:** `c2b47b2` adds no crate and no file outside the
  ontology, `ic-fips`, `ic-cli` and documentation. A `git grep` at `46ee4ee`
  for a public module, struct or function named for HQC, Falcon, FN-DSA or
  McEliece under `crates/` found none.
- **`46ee4ee`:** ontology, `ic-fips` and documentation only. No public
  cryptographic item.
- **The three-way hybrid: committed.** Re-checked at `0c89c1c` on
  2026-12-05: `crates/ic-hpke/src/mlkem1024_frodokem1344_p384.rs` (from
  `e2979ef`, with rustdoc fixes in `7700df5`) asserts the sizes 23,185,
  23,361 and 43,200 at compile time (lines 165 to 167), and its `LABEL` is
  `IronCrypto ML-KEM-1024+FrodoKEM-1344-SHAKE+ECDH-P-384 v1` (line 170). Its
  head quotes SP 800-227's approval sentence for the combiner form and says
  this is not a claim that the module or KEM is approved. `ironcrypto`
  re-exports `ic_frodokem` as `frodokem` and `ic_hpke` as `hpke`. The
  statements in the draft match it. What the earlier check recorded, kept
  for the record: it was then **uncommitted**
  on `pq-diversity`: the new files
  `crates/ic-hpke/src/mlkem1024_frodokem1344_p384.rs` and its test,
  `scripts/gen_hybrid_kem_vectors.py`, and modifications to `ic-hpke`'s
  `Cargo.toml` (a new dependency on `ic-frodokem`) and `lib.rs`
  (`pub mod mlkem1024_frodokem1344_p384`), the ontology and
  `ic-fips/src/selftest.rs`. The statements in the draft come from that
  module's head comment (components, SP 800-227 section 4.6.2, SP 800-56C
  Rev. 2 one-step with SHA-512 and L = 256, sizes 23,185 / 23,361 / 43,200,
  "IronCrypto's construction, not a published one") and the work-in-progress
  registry entry `mlkem1024-frodokem1344-ecdh-p384`. All of it may change
  before it is committed: re-read the committed module and replace the
  bracketed notes, or delete the three [pending] passages if it does not
  ship in this release. A second look the same day found further
  uncommitted edits in `crates/ic-frodokem/src/lib.rs` and `variants.rs`
  (not read). The FrodoKEM statements above are from `46ee4ee`, so re-check
  them against what is committed.
- **Labelled signatures:** `d116f95` on `ratchet-labelled-sign`:
  `Identity::sign_labelled`,
  `IdentityPublic::verify_labelled`, `MAX_SIGNATURE_LABEL`, through the
  identity's existing `Signer`; the commit and its CHANGELOG entry. The two
  suites' signature algorithms are the 0.6.0 notice's.
- **`followups-0.7`:** `git diff --stat 9c5b6d7 followups-0.7` touches
  `ic-cipher/src/chacha/poly_ifma.rs` and `ic-ec/src/nist/safegcd.rs`
  (`#[allow(dead_code)]` and comments only, read in full in `5897800`) and two
  documentation files.

### Not verified

- **ISO/IEC 18033-2:2006/Amd 2:2026 was not read.** That FrodoKEM is in it,
  and that draft-03 is aligned with it, is the draft authors' statement as
  the repository quotes it. The repository attributes it to the designers
  throughout (`ic-frodokem`'s crate head and the registry entry), and so does
  the message. Drop the clause if you would rather cite only the draft.
- **No document was looked up**: not draft-longa-cfrg-frodokem-03,
  SP 800-227, SP 800-56C Rev. 2 or the NIST reports. Section numbers are
  the repository's.
- **Correctness was not checked.** The KAT and break-check claims in the
  commit messages were not re-run.
- **Every row carried over from the 0.6.0 notice** is carried over
  unverified, as that notice carried over 0.5.0's.
- **The integrated tree, `0c89c1c`, was checked for what changes the
  notice only:** 26 crate directories, each with `publish.workspace = true`;
  the workspace `members` add `crates/ic-frodokem` and nothing else; the
  source files added under `crates/` since `9c5b6d7` are `ic-frodokem`'s
  four, the hybrid module, and `ic-mldsa/src/ironproof.rs`, which is
  `#[cfg(test)]`. The other merged branches (`nist-finding`, `proof-cites`,
  `ed25519-mutants`, `mldsa-lean-support`) add tests, ontology notes and
  documentation, not functionality. `ct-int-domain` in the main checkout is
  not in this tree and was not examined.
