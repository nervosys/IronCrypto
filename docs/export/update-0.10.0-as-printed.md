# Updated notification for 0.10.0: the text printed, reported sent

The text of an updated notification under 15 CFR §742.15(b), drafted on
2026-12-11 for IronCrypto 0.10.0 against the integrated tree,
`integrate-0.10d` at `c9bd3b9`, whose manifests still read 0.9.0. 0.9.0 was
published from `aa588fb`, tagged `v0.9.0`, its notice is
`docs/export/update-0.9.0-as-printed.md`, and its publication record is
`4c031c3` in `docs/export/notification.md`. It was printed in full for the
maintainer on 2026-12-11. The maintainer then wrote "sent" and, asked,
confirmed it went out as printed for version 0.10.0, keeping all three
`CHANGES` bullets.

**This is the text as printed, with its blanks, not the message as sent**:
the contact fields and the date of the previous notification are the
maintainer's to fill in and are not inferred here. The bracketed "[to be
confirmed by the maintainer]" after the version is as printed; the maintainer
confirmed 0.10.0. Whether and when it was sent, and to whom, is recorded in
`docs/export/notification.md` only as the maintainer reports it.

`docs/EXPORT.md` is left as it was.

## Why an update

The next release adds no package and adds cryptographic functionality: HPKE
with HKDF-SHA512, with the one-stage SHAKE128 and SHAKE256 key schedules, and
with the export-only mode (the last two are what `update-0.9.0-as-printed.md`
listed as "still not provided"), plus ML-DSA in two protocol formats, COSE and
RFC 3161 time-stamp tokens. What it changes:

- **No new location.** The packages are the twenty-six of the 0.9.0 notice:
  `crates/` at `c9bd3b9` lists the same twenty-six directories as at
  `v0.9.0`, the workspace `members` are unchanged, and no `Cargo.toml`
  (workspace or crate) differs between `v0.9.0` and `c9bd3b9`, so no
  dependency is added. The GitHub repository is unchanged.
- **New cryptographic functionality:**
  - **HPKE HKDF-SHA512, one-stage SHAKE key schedules and export-only mode**
    (`9109a76`, `8a94a5f`), in `ic-hpke`: `Kdf::Sha512` (`0x0003`,
    RFC 9180), `Kdf::Shake128` (`0x0010`) and `Kdf::Shake256` (`0x0011`)
    (draft-ietf-hpke-hpke-06, one-stage `LabeledDerive` key schedule), and
    `Aead::ExportOnly` (`0xFFFF`, RFC 9180). The three new KDFs are
    selectable through `ic_hpke::pq::Suite`, so with the six
    post-quantum/hybrid KEMs in base and PSK modes; the DHKEM suites keep
    their fixed KDFs (HKDF-SHA256 for X25519 and P-256, HKDF-SHA384 for
    P-384), and `ExportOnly` is accepted by every DHKEM mode and every
    post-quantum/hybrid suite. The TurboSHAKE KDFs (`0x0012`, `0x0013`)
    remain unimplemented.
  - **ML-DSA in COSE_Sign1** (`de77394`), in `ic-sig`, `ic_sig::cose`:
    `Algorithm::MlDsa44` (`-48`), `MlDsa65` (`-49`), `MlDsa87` (`-50`),
    FIPS 204 pure ML-DSA with empty context (RFC 9964). A new protocol
    binding of a primitive already listed.
  - **ML-DSA RFC 3161 time-stamp token verification** (`6fcbb38`), in
    `ic-sig`, `ic_sig::tsp`: `id-ml-dsa-44`, `id-ml-dsa-65`, `id-ml-dsa-87`
    with RFC 9882's parameter and digest rules. Verification only; a new
    protocol binding of a primitive already listed.
- **No change in kind:**
  - Breaking API change: `ic_hpke::Aead` is now `#[non_exhaustive]`.
  - Performance with outputs unchanged: SLH-DSA-SHAKE batched Keccak
    (`c0f381a`), ML-DSA keygen/PCT/packing (`c7d6e96`), ML-KEM encaps/decaps
    (`22c474a`), X25519 ladder and P-256/P-521 IFMA (`1862bd2`), RSA IFMA
    window kernel and select (`31c034b`), short-message ChaCha20-Poly1305
    (`d2c66b5`).
  - Residue and stack scrubbing: AES-NI CTR counter spill and HPKE
    `Context` layout (`30d8a75`), warnings hygiene (`a47381e`). Outputs
    unchanged.
  - Compiled-code CT probes and audit rules (`32e7f7a`, `71b255e`,
    `9068d34`), ontology entries (`4de4f82`, `77d2d5f`), Android emulator
    verification (`7da9dae`, `30d8a75`), CHANGELOG/FIPS/PLATFORMS updates,
    and a rustdoc fix (`c9bd3b9`).
  - Self-tests: `TEST_COUNT` 159 (96 approved-only), unchanged from 0.9.0;
    the HPKE self-tests were extended (draft-ietf-hpke-pq-05 A.11/A.12
    first encryptions) and `cose::self_test()` gained an ML-DSA-44 round
    trip.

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
cryptographic functionality as of version 0.10.0 [to be confirmed by the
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
  Version:         0.10.0 [to be confirmed by the maintainer]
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

  These are the twenty-six packages and the repository of the previous
  notification. No location is added.

  The source code is publicly available at these locations without
  restriction on access and without charge.

CHANGES SINCE THE PREVIOUS NOTIFICATION
  Added since version 0.9.0:
    - HPKE, Hybrid Public Key Encryption (RFC 9180), extended in the
      package ic-hpke with the HKDF-SHA512 key-derivation function
      (RFC 9180) and the one-stage SHAKE128 and SHAKE256 key schedules of
      the public IETF Internet-Draft draft-ietf-hpke-hpke-06, each with the
      six post-quantum and hybrid key-encapsulation mechanisms already
      listed, in base and PSK modes; and with RFC 9180's export-only mode,
      which derives exported secrets without encrypting, across all of the
      HPKE suites listed below.
    - ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures (FIPS 204) in
      COSE_Sign1 messages (RFC 9964), in the package ic-sig. ML-DSA is
      already listed; this adds no new primitive.
    - Verification of RFC 3161 time-stamp tokens signed with ML-DSA-44,
      ML-DSA-65 or ML-DSA-87 (RFC 9882), in the package ic-sig. ML-DSA is
      already listed; this adds no new primitive.

CRYPTOGRAPHIC FUNCTIONALITY
  IronCrypto implements published algorithms only. It contains no
  proprietary or unpublished cryptographic functionality. Most are specified
  in standards. The rest are specified in public documents:
  XChaCha20-Poly1305, SSH's chacha20-poly1305@openssh.com, FrodoKEM, the
  composite ML-KEM KEMs, the X-Wing, MLKEM768-P256 and MLKEM1024-P384 hybrid
  KEMs, and HPKE with post-quantum and hybrid KEMs and HPKE's one-stage
  SHAKE key schedules in IETF Internet-Drafts; PQXDH, the Double Ratchet
  with its Sparse Post-Quantum and Triple Ratchets, and the ML-KEM Braid in
  Signal's published specifications; BLAKE3 in its authors' specification;
  bcrypt in a paper (USENIX, 1999), on the Blowfish cipher of another (Fast
  Software Encryption, 1993); yescrypt, used only to verify existing
  password hashes, in its authors' published reference implementation; the
  messaging package's sealed-sender and device-provisioning constructions,
  in that package's published source; and the hybrid KEM of ML-KEM-1024,
  FrodoKEM-1344-SHAKE and ECDH P-384, in the published source of the package
  ic-hpke. These constructions combine only algorithms listed here.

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
                             groups ffdhe2048 to ffdhe8192 and the RFC 3526
                             MODP groups of 2048 to 8192 bits
                             (SP 800-56A)
    Public-key encryption    HPKE base, PSK, Auth and AuthPSK modes (RFC 9180)
                             with DHKEM(X25519, HKDF-SHA256), DHKEM(P-256,
                             HKDF-SHA256) or DHKEM(P-384, HKDF-SHA384), and
                             AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 or
                             the export-only mode;
                             HPKE base and PSK modes (RFC 9180) with the KEMs
                             MLKEM768-P256, MLKEM1024-P384, ML-KEM-512,
                             ML-KEM-768, ML-KEM-1024 or X-Wing
                             (draft-ietf-hpke-pq-05), HKDF-SHA256,
                             HKDF-SHA384 or HKDF-SHA512 (RFC 9180) or the
                             one-stage SHAKE128 or SHAKE256 key schedule
                             (draft-ietf-hpke-hpke-06), and AES-128-GCM,
                             AES-256-GCM, ChaCha20-Poly1305 or the
                             export-only mode, with key pairs derived by
                             SHAKE256 (draft-ietf-hpke-hpke-06);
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
                             SHA3-256 (draft-connolly-cfrg-xwing-kem-11),
                             MLKEM768-P256, ML-KEM-768 with ECDH P-256 and
                             SHA3-256, and MLKEM1024-P384, ML-KEM-1024 with
                             ECDH P-384 and SHA3-256
                             (draft-irtf-cfrg-concrete-hybrid-kems-04);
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
                             PKCS#10 certification requests (RFC 2986);
                             COSE_Sign1 signed messages (RFC 9052, RFC 9053,
                             RFC 9864, RFC 9964) in CBOR (RFC 8949), signed
                             with the algorithms above; RFC 3161 time-stamp
                             token verification (RFC 3161, RFC 5652,
                             RFC 5035, RFC 5816, RFC 9882), verified with the
                             hashes and signatures above

  IronCrypto is not FIPS 140-3 validated and holds no CMVP certificate. The
  standards above are cited to identify the algorithms implemented, not to
  claim validation.

<name>
<title>, Nervosys
<date>
```


## Checked against

Not part of the message. Checked on 2026-12-11 with `git log`, `git diff`,
`git ls-tree` and reads of the integrated tree `integrate-0.10d` at
`c9bd3b9`: no version bump, no push, no cargo publish, and no network access.

### Sources

- **Format, wording and the carried-over text:**
  `docs/export/update-0.9.0-as-printed.md`. The cover lines, the regulation
  citation, the submitter and previous-notification blanks, the item block,
  the locations, the publicly-available sentence, the closing statement on
  validation and every functionality row except "Public-key encryption" and
  "Encodings" are the 0.9.0 text unchanged. The public-documents paragraph
  adds HPKE's one-stage SHAKE key schedules. The 0.9.0 bullets in "Changes"
  are replaced by the additions since `v0.9.0`.
- **The package list:** `git ls-tree --name-only crates/` at `v0.9.0`
  (`aa588fb`) and at `c9bd3b9` gives the same twenty-six directories;
  `git diff v0.9.0 c9bd3b9 -- Cargo.toml '*/Cargo.toml'` is empty.
- **HPKE additions:** reads of `crates/ic-hpke/src/lib.rs` and
  `crates/ic-hpke/src/pq.rs` at `c9bd3b9`. `Kdf` has five variants
  (`Sha256`, `Sha384`, `Sha512`, `Shake128`, `Shake256`); the DHKEM
  `setup_sender*`/`setup_receiver*` functions take an `Aead` but no `Kdf`;
  `pq::Suite::new(kem, kdf, aead)` takes all three and refuses none of the
  combinations.
- **New public items:** an added-lines scan of `git diff -U0 v0.9.0 c9bd3b9
  -- crates/*/src/` for `pub` items. Besides the `ic-hpke` and `ic-sig`
  additions, the hits are `ct-probes`-gated items (`ic_ec::ct_probes`,
  `ic_ec::nist::ifma::probes`) and crate-private helpers.
  `crates/ic-slhdsa/src/batch.rs` is the only new source file under
  `crates/*/src/` since `v0.9.0`, and it is crate-private.

### Not verified

- **No external document was looked up:** not RFC 9180,
  draft-ietf-hpke-hpke-06, RFC 9964, RFC 9882, FIPS 204 or the IANA HPKE and
  COSE registries. The RFC numbers, draft revision, identifiers and titles
  are the repository's (`crates/ic-ontology/src/standards.rs`, CHANGELOG).
- **Every row carried over from the 0.9.0 notice** is carried over
  unverified, including the FrodoKEM `draft-longa-cfrg-frodokem-03`
  citation.
- **Whether the two ML-DSA protocol bullets belong in `CHANGES`** was the
  maintainer's call; they were kept as printed.
- **Tree coverage:** drafted against `integrate-0.10d` at `c9bd3b9`. Printed
  for the maintainer and reported sent against that tree. Three commits
  follow it before the version commit and add no package, algorithm or
  public cryptographic function: an `ic-rustls` test-only change for rustls
  0.23.49's server group ranking, this notice's draft, and this notification
  record.
