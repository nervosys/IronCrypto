# Updated notification for 0.8.0: the text printed, reported sent

The text of an updated notification under 15 CFR §742.15(b), drafted on
2026-12-07 against `e57bb13` and updated on 2026-12-08 for IronCrypto 0.8.0
against the integrated tree, `integrate-0.8h` at `5e6ba3c`, whose manifests
still read 0.7.0. 0.7.0 was published from `35b27bc`, tagged `v0.7.0`, and
its notice is `docs/export/update-0.7.0-as-printed.md`. It was printed in
full for the maintainer on 2026-12-08 ("Print out the export notice"). The
maintainer then wrote "Sent" and, asked, confirmed it went out as printed,
with version 0.8.0, keeping the FrodoKEM `draft-longa-cfrg-frodokem-03`
citation and all `CHANGES` bullets.

**This is the text as printed, with its blanks, not the message as sent**:
the contact fields and the date of the previous notification are the
maintainer's to fill in and are not inferred here. The bracketed "[to be
confirmed by the maintainer]" after the version is as printed; the maintainer
confirmed 0.8.0. Whether and when it was sent, and to whom, is recorded in
`docs/export/notification.md` only as the maintainer reports it.

`docs/EXPORT.md` is left as it was.

## Why an update

The next release adds no package and adds cryptographic functionality: HPKE
over KEMs the library already had, and finite-field Diffie-Hellman over five
more groups. What it changes:

- **No new location.** The packages are the twenty-six of the 0.7.0 notice:
  `crates/` at `5e6ba3c` lists the same twenty-six directories as at
  `v0.7.0`, the workspace `members` are unchanged, and every manifest
  inherits the workspace's `publish = true`. The GitHub repository is
  unchanged.
- **New cryptographic functionality:**
  - **HPKE with post-quantum and hybrid KEMs** (`5bb0014`), in `ic-hpke`,
    `ic_hpke::pq`: HPKE base mode (RFC 9180's key schedule, context and
    exporter, the code the DHKEM suites run) over the KEMs of
    draft-ietf-hpke-pq-05, an Internet-Draft: MLKEM1024-P384 (KEM ID
    `0x0051`), ML-KEM-1024 (`0x0042`) and X-Wing (`0x647A`), with HKDF-SHA256
    or HKDF-SHA384 and AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305.
    `DeriveKeyPair` is SHAKE256 `LabeledDerive` from draft-ietf-hpke-hpke-06
    section 4.4. Single-shot `seal`/`open`, and their in-place forms.
    `ic_hpke::Kdf`, which was crate-private, is now public. Re-exported
    through `ironcrypto::hpke`. Not provided: PSK and auth modes,
    MLKEM768-P256, ML-KEM-512 and -768, and the SHAKE and TurboSHAKE
    single-stage KDFs.
  - **Finite-field Diffie-Hellman over the RFC 3526 MODP groups**
    (`c18673d`, merged on `integrate-0.8d`), in `ic-rsa`:
    `ic_rsa::{Modp2048, Modp3072, Modp4096, Modp6144, Modp8192}`, the 2048-
    to 8192-bit MODP groups 14 to 18, beside the RFC 7919 groups and through
    the same code: key generation, public-key validation and key agreement.
    SSH's `diffie-hellman-group14-sha256` (RFC 9142), `group16-sha512` and
    `group18-sha512` use them. SP 800-56A Rev. 3 lists them among its
    safe-prime groups. 0.7.0 listed FFDH over the RFC 7919 groups only.
  - **What was already in 0.7.0, and so is not new:** each of the three KEMs
    on its own. X-Wing (`ic_hpke::xwing`, draft-connolly-cfrg-xwing-kem-11)
    and MLKEM1024-P384 (`ic_hpke::mlkem1024_p384`,
    draft-irtf-cfrg-concrete-hybrid-kems-04) were listed in the 0.7.0 notice
    as hybrid KEMs, and ML-KEM-1024 under FIPS 203. HPKE's DHKEM suites, HKDF,
    SHAKE256 and the three AEADs were listed too. What is new is HPKE over
    those three KEMs, and the SHAKE256 key derivation HPKE adds to them.
- **New interfaces with no new primitive:**
  - Allocation-free ML-DSA entry points (`305c211`): `keygen_streamed`,
    `sign_streamed`, `sign_deterministic_streamed`, `sign_prehash_streamed`,
    `sign_mu_streamed`, `verify_streamed`, `verify_prehash_streamed` and
    `verify_mu_streamed` in each of `ic_mldsa::sign44`, `sign` and `sign87`.
    The same bytes as the default functions.
  - Allocation-free signature verification by algorithm (`0a5b7b9`):
    `ic_sig::verify_streamed`, `verify_spki_streamed` and
    `ic_sig::composite::verify_streamed`, over the algorithms `ic_sig`
    already verified.
  - Keying in the caller's memory (`b3b0b25`): `Mac::new_in` with
    `Mac::finalize_in_place`, and `Aead::new_in`, which HMAC, AES-GCM and
    ChaCha20-Poly1305 implement; `ic_core::WipedSlot`. With `9c02aea` and
    `325ed48`, `ic_rsa::uint`'s `FixedModulus::pow_into`, an exponentiation
    that writes into the caller's value. Same outputs.
  - An anti-replay window for datagrams (`c549eb4`, merged on
    `integrate-0.8d`): `ic_cipher::WindowedOpener`, which
    opens AEAD packets that arrive out of order and refuses each counter's
    second use, per RFC 4303 section 3.4.3 and RFC 6479. It calls the
    existing AEADs and adds no primitive.
  - COSE_Sign1 signed messages (`8b02606`, `f49a116`): `ic_sig::cose`,
    signing and verification of the single-signer CBOR Object Signing and
    Encryption structure (RFC 9052, algorithms per RFC 9053 and RFC 9864),
    with a CBOR encoder and reader (RFC 8949), over the signature algorithms
    `ic_sig` already had: ECDSA P-256/P-384/P-521, RSA-PSS and Ed25519. A
    message format, like the X.509 issuance listed in 0.7.0; no new
    primitive, and no encryption.
  - RFC 3161 time-stamp token verification (`3c0d2c1`, `02fa49a`):
    `ic_pkix::tsp` parses a `TimeStampToken` (CMS `SignedData`, RFC 5652,
    over a `TSTInfo`, RFC 3161, with `ESSCertIDv2`, RFC 5035 / RFC 5816) in
    strict DER without allocating, and `ic_sig::tsp` verifies the imprint,
    signed attributes, certificate binding and signature over ECDSA
    P-256/P-384/P-521, RSA PKCS#1 v1.5 and PSS, and Ed25519 (no SHA-1).
    `ic_sig::cose` adds `c2pa_timestamp_to_be_signed`, `sig_tst2_tokens` and
    `verify_sig_tst2` for C2PA 2.2 section 10.3.2.5 v2 time-stamps. A
    verification format over existing hashes and signatures; no new
    primitive, and no encryption.
- **No change in kind:**
  - Ontology: three registry entries for the new HPKE suites, the intent
    `encrypt-to-public-key`, and `hpke-mlkem1024-p384` as a member of the
    library's CNSA 2.0 profile (`5bb0014`, `d3e71d6`). Data that answers
    `recommend`; it is not an approval of any kind and the message does not
    mention it.
  - Residue and stack scrubbing: secrets no longer left in dead stack or in
    callee-saved registers by ML-KEM's prepared keys, RSA key generation and
    FFDH, the NIST curves' selects, recoding and multiplications, Ed25519 and
    Ed448 `from_seed`, Ed448 signing, RFC 6979, ECDSA signing, HMAC, SHA-2,
    HKDF, AES-GCM's nonce and HPKE's context (`b6e9621`, `eaea34f`,
    `42b3396`, `078a00b`, `c371945`, `d9b3d6b`, `61d5e3b`, `da63894`,
    `128916e`, `a3a6847`, `d1a3230`, `56057d7`, `dc1592a`, `e6473a4`,
    `5951f19`, `73ee52e`, `9c02aea`, `325ed48`). Outputs
    unchanged.
  - Compiled-code probes and their audit script, and the pinned probe
    compiler (`25f9fab`, `9b7f1a6`, `60a570e`, `da63894`, `1c508a9`,
    `11fe078`, `27179a2`); with them, three branches on public values
    removed from the NIST curves' windowed multiplications, same operations
    in the same order.
  - A correctness fix: AVX-512 registers written by inline assembly without
    being declared can no longer be inlined into a caller compiled with
    AVX-512 (`ae6046f`).
  - AES key setup on the ARMv8 backend now runs under `PSTATE.DIT`, as its
    encryption already did, with a test that every ARMv8 kernel call holds
    the guard (`a3a45a9`).
  - Tests, build and documentation: tests built without `std` (`eb5c66d`),
    test pins of the ML-KEM AVX2 NTT driver (`872b49d`, `108ce88`), the HPKE
    residue tests gated out of the approved-only build (`a3a8b06`), an
    optional dependency in `ic-ffi` (`f1adf4b`), `check.sh` (`0a5f9e1`),
    `AGENTS.md` (`80b9996`), doc comments (`855725a`, `27179a2`), the 0.7.0
    publication record (`43779af`) and documentation (`12a4bf6`, `d29d137`,
    `e57bb13`).
  - Hardening, visibility and performance with no change in functionality:
    RSA exponent blinding (`54d733e`), ChaCha20 AVX2 dead-stack clearing
    (`9383f7d`), making `ic_cipher::aes::{portable, bitslice, x86, aarch64}`
    crate-private (`63f0e68`), NIST field zero-tests in general registers
    (`36684f0`), and x86-64/AVX2/AVX-512 IFMA speed-ups across AES key
    expansion, AES-GCM key setup, SHA-512, ChaCha20-Poly1305, P-384 signing
    inverse, ML-DSA verification, and RSA-2048/3072/4096 dual CRT
    exponentiation (`b0dde1f`). Outputs unchanged.
  - Self-tests: `TEST_COUNT` 155 (was 145; 96 approved-only): three HPKE PQ
    CASTs, five MODP CASTs, one COSE_Sign1 CAST and one RFC 3161 time-stamp
    CAST.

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
cryptographic functionality as of version 0.8.0 [to be confirmed by the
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
  Version:         0.8.0 [to be confirmed by the maintainer]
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
  Added since version 0.7.0:
    - HPKE, Hybrid Public Key Encryption (RFC 9180), in base mode, with the
      post-quantum and hybrid key-encapsulation mechanisms of the public
      IETF Internet-Draft draft-ietf-hpke-pq-05: MLKEM1024-P384, ML-KEM-1024
      and X-Wing, each with HKDF-SHA256 or HKDF-SHA384 and AES-128-GCM,
      AES-256-GCM or ChaCha20-Poly1305, in the package ic-hpke. Key pairs
      are derived from a seed with SHAKE256, as specified in the public
      IETF Internet-Draft draft-ietf-hpke-hpke-06. The three
      key-encapsulation mechanisms, the key derivation functions, SHAKE256
      and the AEADs were already listed; this combines them under HPKE.
    - Entry points that allocate no memory for ML-DSA key generation,
      signing and verification, in the package ic-mldsa, and for signature
      verification by algorithm, in the package ic-sig, giving the same
      results as the existing functions. This adds no new primitive.
    - Finite-field Diffie-Hellman over the 2048- to 8192-bit MODP groups
      of RFC 3526 (groups 14 to 18), in the package ic-rsa, beside the
      RFC 7919 groups already listed.
    - Interfaces that key HMAC, AES-GCM and ChaCha20-Poly1305 in memory
      supplied by the caller, giving the same results as the existing
      ones. This adds no new primitive.
    - An anti-replay window for packets that arrive out of order
      (RFC 4303, RFC 6479), in the package ic-cipher, over the existing
      AEADs. This adds no new primitive.
    - Signing and verification of COSE_Sign1 messages (RFC 9052), in the
      package ic-sig, with ECDSA, RSA-PSS or Ed25519 signatures already
      listed. This adds no new primitive.
    - Verification of RFC 3161 time-stamp tokens (CMS SignedData, RFC 5652,
      with ESSCertIDv2, RFC 5035 and RFC 5816; plus C2PA sigTst2
      time-stamps over COSE_Sign1), in the packages ic-pkix and ic-sig,
      with SHA-2 hashes and ECDSA, RSA PKCS#1 v1.5/PSS or Ed25519
      signatures already listed. This adds no new primitive.

CRYPTOGRAPHIC FUNCTIONALITY
  IronCrypto implements published algorithms only. It contains no
  proprietary or unpublished cryptographic functionality. Most are
  specified in standards. The rest are specified in public documents:
  XChaCha20-Poly1305, SSH's chacha20-poly1305@openssh.com, FrodoKEM, the
  composite ML-KEM KEMs, the X-Wing and MLKEM1024-P384 hybrid KEMs, and
  HPKE with post-quantum and hybrid KEMs in IETF Internet-Drafts; PQXDH,
  the Double Ratchet with its Sparse Post-Quantum and Triple Ratchets, and
  the ML-KEM Braid in Signal's published specifications; BLAKE3 in its
  authors' specification; bcrypt in a paper (USENIX, 1999), on the
  Blowfish cipher of another (Fast Software Encryption, 1993); yescrypt,
  used only to verify existing password hashes, in its authors' published
  reference implementation; the messaging package's sealed-sender and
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
                             groups ffdhe2048 to ffdhe8192 and the RFC 3526
                             MODP groups of 2048 to 8192 bits
                             (SP 800-56A)
    Public-key encryption    HPKE base mode (RFC 9180) with DHKEM(X25519,
                             HKDF-SHA256), DHKEM(P-256, HKDF-SHA256) or
                             DHKEM(P-384, HKDF-SHA384), and AES-128-GCM,
                             AES-256-GCM or ChaCha20-Poly1305;
                             HPKE base mode (RFC 9180) with the KEMs
                             MLKEM1024-P384, ML-KEM-1024 or X-Wing
                             (draft-ietf-hpke-pq-05), HKDF-SHA256 or
                             HKDF-SHA384, and AES-128-GCM, AES-256-GCM or
                             ChaCha20-Poly1305, with key pairs derived by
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
                             PKCS#10 certification requests (RFC 2986);
                             COSE_Sign1 signed messages (RFC 9052, RFC 9053,
                             RFC 9864) in CBOR (RFC 8949), signed with the
                             algorithms above; RFC 3161 time-stamp token
                             verification (RFC 3161, RFC 5652, RFC 5035,
                             RFC 5816), verified with the hashes and
                             signatures above

  IronCrypto is not FIPS 140-3 validated and holds no CMVP certificate. The
  standards above are cited to identify the algorithms implemented, not to
  claim validation.

<name>
<title>, Nervosys
<date>
```

## Checked against

Not part of the message. Checked on 2026-12-07 with `git log`, `git show`,
`git diff` and reads of the tree at `e57bb13` in a fresh worktree: no build
beyond the repository's pre-commit check, no cargo publish, and no network
beyond a `git fetch`.

### Sources

- **Format, wording and the carried-over text:**
  `docs/export/update-0.7.0-as-printed.md` and the 0.7.0 sections of
  `docs/export/notification.md`, at `e57bb13`. The cover lines, the
  regulation citation, the submitter and previous-notification blanks, the
  item block, the publicly-available sentence, the closing statement on
  validation and every functionality row except "Public-key encryption" are
  the 0.7.0 text unchanged. The public-documents paragraph gains "and HPKE
  with post-quantum and hybrid KEMs" among the IETF Internet-Drafts. The
  0.7.0 line on composite ML-DSA citing RFC 10073 is dropped from
  "Changes", being a change since 0.6.0, not since 0.7.0.
- **The package list:** `git ls-tree crates/` at `v0.7.0` and at `e57bb13`
  give the same twenty-six directories. Each `crates/*/Cargo.toml` at
  `e57bb13` has `name` equal to its directory and `publish.workspace =
  true`, and the workspace has `publish = true`. The workspace `members`
  are those of `v0.7.0`; the only manifest changes since are a test
  dev-dependency in `ic-ec` and an optional dependency in `ic-ffi`
  (`f1adf4b`). The URLs are in the 0.7.0 notice's order. None was fetched.
- **HPKE with post-quantum KEMs:** `5bb0014` and
  `crates/ic-hpke/src/pq.rs` at `e57bb13`: the module head (draft-ietf-hpke-pq-05,
  base mode, the three KEMs and their IDs, `DeriveKeyPair` by SHAKE256
  `LabeledDerive` from draft-ietf-hpke-hpke-06 section 4.4, what is not
  provided), `PqKem`, `Suite::new(kem, kdf, aead)`, and the `Kdf`
  (`Sha256`, `Sha384`) and `Aead` (`Aes128Gcm`, `Aes256Gcm`,
  `ChaCha20Poly1305`) enums in `crates/ic-hpke/src/lib.rs`. `Kdf` was
  `pub(crate)` at `v0.7.0`. `ironcrypto` has `pub use ic_hpke as hpke`.
- **Already in 0.7.0:** `pub mod xwing` and `pub mod mlkem1024_p384` in
  `crates/ic-hpke/src/lib.rs` at `v0.7.0`, and the 0.7.0 notice's
  Post-quantum row. The module head says the three KEMs are "this crate's
  existing ones unchanged". The only new source file under `crates/*/src`
  since `v0.7.0` is `crates/ic-hpke/src/pq.rs`.
- **New public items:** an added-lines grep of `git diff v0.7.0 e57bb13 --
  crates/` for `pub fn`, `pub struct`, `pub enum`, `pub mod` and the like,
  outside tests. Besides `ic_hpke::pq` and the interfaces listed above, the
  hits are in `ic_ec::ct_probes` (`#[doc(hidden)]`, probe wrappers),
  `ic_hash`'s `#[doc(hidden)]` re-exports (`hmac_sha256_finish_into`), and
  `ic_fips`'s `TEST_COUNT`.
- **Interfaces:** `305c211` (ML-DSA), `0a5b7b9` (`ic_sig`), `b3b0b25`
  (`new_in`, `WipedSlot`), `325ed48` and `9c02aea` (`pow_into`), and the
  CHANGELOG `## Unreleased` entries for each.

### Not verified

- **No document was looked up:** not draft-ietf-hpke-pq-05,
  draft-ietf-hpke-hpke-06, RFC 9180 or the IANA HPKE registry. The draft
  revisions, section number and KEM identifiers are the repository's.
- **Correctness was not checked.** The test-vector and self-test claims in
  the commit messages and the CHANGELOG were not re-run.
- **Every row carried over from the 0.7.0 notice** is carried over
  unverified, as that notice carried over 0.6.0's.
- **Whether the interface items belong in the message at all** is the
  maintainer's call. The 0.7.0 notice listed `ic-ratchet`'s labelled
  signatures, an interface with no new primitive, so the same is done here;
  delete those two items if you would rather list only the HPKE addition.
- **Tree coverage:** initially drafted against `e57bb13` on 2026-12-07 and
  updated on 2026-12-08 against `integrate-0.8h` (`5e6ba3c`), which merges
  `ffdh-modp-groups` (`c18673d`), `windowed-opener` (`c549eb4`), `cose-sign1`
  (`8b02606`, `f49a116`), `tsp-rfc3161` (`3c0d2c1`, `02fa49a`),
  `perf-rsa-dual-big` (`b0dde1f`), `aes-modules-private` (`63f0e68`), and
  `chacha-stack-scrub` (`9383f7d`), plus the performance/hardening merges on
  `origin/master` through `9cdc930`. Every new file under `crates/*/src`
  since `v0.7.0` and the 26-package `crates/` listing were re-checked at
  `5e6ba3c`. Printed for the maintainer and reported sent against `5e6ba3c`;
  only this notification record and the 0.8.0 version/documentation bump
  follow before `v0.8.0`, adding no package, algorithm or public
  cryptographic function.
