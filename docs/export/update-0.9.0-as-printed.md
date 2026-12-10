# Updated notification for 0.9.0: the text printed, reported sent

The text of an updated notification under 15 CFR §742.15(b), drafted on
2026-12-09 for IronCrypto 0.9.0 against the integrated tree,
`integrate-0.9d` at `3820575`, whose manifests still read 0.8.0. 0.8.0 was
published from `77eecb0`, tagged `v0.8.0`, its notice is
`docs/export/update-0.8.0-as-printed.md`, and its publication record is
`fd4e397` in `docs/export/notification.md`. It was printed in full for the
maintainer on 2026-12-09. The maintainer then wrote "sent" and, asked,
confirmed it went out as printed for version 0.9.0, keeping the FrodoKEM
`draft-longa-cfrg-frodokem-03` citation and all five `CHANGES` bullets.

**This is the text as printed, with its blanks, not the message as sent**:
the contact fields and the date of the previous notification are the
maintainer's to fill in and are not inferred here. The bracketed "[to be
confirmed by the maintainer]" after the version is as printed; the maintainer
confirmed 0.9.0. Whether and when it was sent, and to whom, is recorded in
`docs/export/notification.md` only as the maintainer reports it.

`docs/EXPORT.md` is left as it was.

## Why an update

The next release adds no package and adds cryptographic functionality: a
category 3 hybrid KEM (`MLKEM768-P256`), HPKE over three more KEMs the
library already had (plus `MLKEM768-P256`), HPKE PSK mode across all six
post-quantum and hybrid suites, and HPKE PSK, Auth and AuthPSK modes across
the three DHKEM suites. What it changes:

- **No new location.** The packages are the twenty-six of the 0.8.0 notice:
  `crates/` at `3820575` lists the same twenty-six directories as at
  `v0.8.0`, the workspace `members` are unchanged, and every manifest
  inherits the workspace's `publish = true`. The GitHub repository is
  unchanged. The only manifest change is an internal workspace dependency on
  `ic-core` in `crates/ic-json/Cargo.toml` (`7199815`); no third-party
  dependency is added.
- **New cryptographic functionality:**
  - **MLKEM768-P256 hybrid KEM** (`778868e`), in `ic-hpke`,
    `ic_hpke::mlkem768_p256` (re-exported through `ironcrypto::hpke`):
    ML-KEM-768 combined with ECDH on P-256 under SHA3-256 (the C2PRI
    combiner, draft-irtf-cfrg-concrete-hybrid-kems-04 section 4.1 and
    section 3.1.1, built with the CG framework of
    draft-irtf-cfrg-hybrid-kems-12 section 5.5, both Internet-Drafts),
    beside `MLKEM1024-P384` and `X-Wing` already in 0.8.0.
  - **HPKE with three additional post-quantum/hybrid KEMs and PSK mode
    across all six** (`778868e`), in `ic-hpke`, `ic_hpke::pq`: adds
    `MLKEM768-P256` (KEM ID `0x0050`), `ML-KEM-768` (`0x0041`) and
    `ML-KEM-512` (`0x0040`) from draft-ietf-hpke-pq-05 beside
    `MLKEM1024-P384` (`0x0051`), `ML-KEM-1024` (`0x0042`) and `X-Wing`
    (`0x647A`) from 0.8.0, with HKDF-SHA256 or HKDF-SHA384, AES-128-GCM,
    AES-256-GCM or ChaCha20-Poly1305, and SHAKE256 `DeriveKeyPair` from
    draft-ietf-hpke-hpke-06 section 4.4; plus HPKE PSK mode (`mode_psk`,
    RFC 9180 section 5.1.2: `setup_sender_psk`, `setup_sender_psk_derand`,
    `setup_receiver_psk`, `seal_psk`, `seal_psk_in_place`, `open_psk`,
    `open_psk_in_place`) across all six post-quantum and hybrid suites.
    Still not provided: the SHAKE and TurboSHAKE single-stage KDFs
    (`0x0010` to `0x0013`), the export-only AEAD (`0xFFFF`), and Auth or
    AuthPSK modes on post-quantum/hybrid KEMs (draft-ietf-hpke-pq-05 KEMs
    do not support Auth modes).
  - **HPKE PSK, Auth and AuthPSK modes on DHKEM suites** (`778868e`), in
    `ic-hpke` (`ic_hpke`, `ic_hpke::p256` and `ic_hpke::p384`): RFC 9180
    modes 1 (PSK), 2 (Auth) and 3 (AuthPSK)
    (`setup_sender_{psk,auth,auth_psk}`,
    `setup_sender_{psk,auth,auth_psk}_with_ephemeral`,
    `setup_receiver_{psk,auth,auth_psk}`, plus the `DhPrivate` adapters
    `setup_receiver_{psk,auth,auth_psk}_with` at `ic_hpke`'s root) over
    `DHKEM(X25519, HKDF-SHA256)`, `DHKEM(P-256, HKDF-SHA256)` and
    `DHKEM(P-384, HKDF-SHA384)`, beside RFC 9180 base mode already in 0.8.0.
  - **What was already in 0.8.0, and so is not new:** ML-KEM-512 and
    ML-KEM-768 (FIPS 203), ECDH P-256 (SP 800-56A), SHA3-256 and SHAKE256
    (FIPS 202), HKDF, the three AEADs, MLKEM1024-P384, X-Wing, HPKE base
    mode over the three DHKEM suites, and HPKE base mode over
    MLKEM1024-P384, ML-KEM-1024 and X-Wing. What is new is the
    MLKEM768-P256 hybrid KEM combiner, HPKE over MLKEM768-P256, ML-KEM-768
    and ML-KEM-512, HPKE PSK mode across all six post-quantum/hybrid KEMs,
    and HPKE PSK, Auth and AuthPSK modes across the three DHKEM suites.
- **New interfaces with no new primitive:**
  - NIST prime-curve key-pair generation (`509364f`), in `ic-ec`:
    `generate` on `EcdsaP256Sha256`, `EcdsaP384Sha384`, `EcdsaP521Sha512`,
    `EcdhP256`, `EcdhP384` and `EcdhP521`, using FIPS 186-5 Appendix A.2.2
    / SP 800-56A section 5.6.1.2.2 rejection sampling and a FIPS 140-3
    section 10.3.A.2 pair-wise consistency test. Over the existing NIST
    curves; adds no new primitive.
  - Prepared ML-DSA verifying and signing keys (`d1d39d4`, `fc202e3`), in
    `ic-mldsa` (`MlDsa44PreparedVerifyingKey`,
    `MlDsa65PreparedVerifyingKey`, `MlDsa87PreparedVerifyingKey`,
    `MlDsa44PreparedSigningKey`, `MlDsa65PreparedSigningKey` and
    `MlDsa87PreparedSigningKey`, with `new` and `new_streamed`, re-exported
    through `ironcrypto::mldsa`): decode and expand an ML-DSA key once for
    repeated verification or signing. The same bytes as the existing ML-DSA
    functions; adds no new primitive.
  - Constant-time Base64url (`3f1c842`), in `ic-core::codec`: padded and
    unpadded RFC 4648 section 5 encoding and decoding
    (`base64url_encoded_len`, `base64url_encoded_len_nopad`,
    `base64url_encode`, `base64url_encode_nopad`, `base64url_decode`,
    `base64url_decode_nopad`, and the `std` helpers `b64url`,
    `b64url_nopad`, `unb64url`, `unb64url_nopad`), with four compiled-code
    probes. Non-cryptographic encoding.
  - `ic-json` zeroization and strict parsing (`7199815`):
    `ic_core::Zeroize for Json` and `parse_strict` (duplicate-key and
    malformed-escape rejection). Non-cryptographic utility.
- **No change in kind:**
  - Ontology (`778868e`): four new registry entries (`mlkem768-p256`,
    `hpke-mlkem768-p256`, `hpke-ml-kem-768`, `hpke-ml-kem-512`) and
    assumption/exclusion tests. Data that answers `recommend`; not an
    approval of any kind and the message does not mention it.
  - Residue and stack scrubbing: in-place `Hkdf::extract` (`efcd510`),
    unoptimised debug spill scrubbing after AVX2+BMI2 SHA-512/HMAC calls
    (`e25ff3e`), outer `vregs::Wipe` guards on `ic-mldsa`
    `PreparedSigningKey` (`96ef895`), gating `ic-hpke`'s `no_std_residue`
    `base_nonce` check on optimised builds (`8c2beef`), and wiring seven
    release residue/scrub test suites (`ic-mac`, `ic-mldsa`, `ic-cipher`,
    `ic-mlkem`) into `scripts/check.sh` (`0cc9cbd`). Outputs unchanged.
  - Compiled-code probes and audit script (`3f1c842`, `575e37e`): expanded
    to 1,121 gating probe/target checks across nine targets (290 per x86-64
    target, 97 per AArch64 target, 51 per 32-bit target) plus five
    feature-build checks, adding Base64url probes and Wave 2/3 EC and IFMA
    probes (`ct_f51x4_mul_base_dual`, `ct_p521_ifma_mul4`,
    `ct_p521_ifma_select`, `ct_p521_ifma_mul_scalar`,
    `ct_p521_adx_scan_affine`, `ct_p521_digits6`).
  - Performance improvements with no change in functionality: AES-GCM
    forward-only key setup and compacted `HashKey` (`ec1c941`), ML-KEM
    overlapped `H(ek)` and tightened `ByteEncode_12` (`aae278a`),
    SHA-3/SHAKE one-shot and partial-block absorb (`8f1a567`, `fc202e3`),
    register-tail SHA-512 one-shot and AVX2+BMI2 HMAC-SHA-512/384
    (`c4de2ab`), P-521 AVX2/SSE2 fixed-base scan, MULX/ADX `table_mul` and
    4-lane AVX-512 IFMA scalar multiplication (`15c8ce2`, `94fb170`),
    Ed448/X448 SafeGCD inversion and wNAF-9 verify (`15c8ce2`), P-256/P-384
    verify improvements (`15c8ce2`), 8-lane AVX-512 IFMA dual `mul_base`,
    short one-shot `ed25519::hash_to_scalar`, `Fe64::invert` round
    specialization (`7bf280e`), and half-size scalar Ed25519 verification
    with exact mod-`8L` cofactorless reduction (`b0333bf`). Outputs
    unchanged.
  - Platform testing and documentation: Android API 36.1 emulator test runs
    and `ic-mldsa` Android test fixes (`dc6e584`, `96ef895`), the 0.8.0
    publication record (`fd4e397`), RFC 9802 citations alongside RFC 9708
    for HSS/LMS SPKI (`c7b39ac`), and CHANGELOG / FIPS / CONSTANT_TIME /
    PLATFORMS / README refreshes (`e0e1940`, `48282f5`, `c7b39ac`,
    `a8aff13`, `102a1b5`, `0cc9cbd`, `575e37e`).
  - Self-tests (`778868e`): `TEST_COUNT` 159 (was 155; 96 approved-only
    unchanged): four new CASTs (`mlkem768-p256`, `hpke-mlkem768-p256`,
    `hpke-ml-kem-768`, `hpke-ml-kem-512`).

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
cryptographic functionality as of version 0.9.0 [to be confirmed by the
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
  Version:         0.9.0 [to be confirmed by the maintainer]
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
  Added since version 0.8.0:
    - MLKEM768-P256, a hybrid key-encapsulation mechanism combining
      ML-KEM-768 with ECDH P-256 and SHA3-256 (public IETF Internet-Drafts
      draft-irtf-cfrg-concrete-hybrid-kems-04 and
      draft-irtf-cfrg-hybrid-kems-12), in the package ic-hpke, beside
      MLKEM1024-P384 and X-Wing already listed.
    - HPKE, Hybrid Public Key Encryption (RFC 9180), extended in the
      package ic-hpke to three additional post-quantum and hybrid
      key-encapsulation mechanisms of the public IETF Internet-Draft
      draft-ietf-hpke-pq-05 — MLKEM768-P256, ML-KEM-768 and ML-KEM-512 —
      beside MLKEM1024-P384, ML-KEM-1024 and X-Wing already listed, each
      with HKDF-SHA256 or HKDF-SHA384, AES-128-GCM, AES-256-GCM or
      ChaCha20-Poly1305, and SHAKE256 DeriveKeyPair
      (draft-ietf-hpke-hpke-06); plus HPKE pre-shared key (PSK) mode
      (RFC 9180) across all six post-quantum and hybrid suites.
    - HPKE PSK, Auth and AuthPSK modes (RFC 9180), in the package ic-hpke,
      with DHKEM(X25519, HKDF-SHA256), DHKEM(P-256, HKDF-SHA256) and
      DHKEM(P-384, HKDF-SHA384), beside base mode already listed.
    - Key-pair generation for ECDSA and ECDH over NIST P-256, P-384 and
      P-521 (FIPS 186-5 Appendix A.2.2 rejection sampling and pair-wise
      consistency tests), in the package ic-ec, over curves already listed.
      This adds no new primitive.
    - Prepared verifying and signing keys for ML-DSA-44, ML-DSA-65 and
      ML-DSA-87, in the package ic-mldsa, giving the same results as the
      existing functions. This adds no new primitive.

CRYPTOGRAPHIC FUNCTIONALITY
  IronCrypto implements published algorithms only. It contains no
  proprietary or unpublished cryptographic functionality. Most are
  specified in standards. The rest are specified in public documents:
  XChaCha20-Poly1305, SSH's chacha20-poly1305@openssh.com, FrodoKEM, the
  composite ML-KEM KEMs, the X-Wing, MLKEM768-P256 and MLKEM1024-P384
  hybrid KEMs, and HPKE with post-quantum and hybrid KEMs in IETF
  Internet-Drafts; PQXDH, the Double Ratchet with its Sparse Post-Quantum
  and Triple Ratchets, and the ML-KEM Braid in Signal's published
  specifications; BLAKE3 in its authors' specification; bcrypt in a paper
  (USENIX, 1999), on the Blowfish cipher of another (Fast Software
  Encryption, 1993); yescrypt, used only to verify existing password
  hashes, in its authors' published reference implementation; the messaging
  package's sealed-sender and device-provisioning constructions, in that
  package's published source; and the hybrid KEM of ML-KEM-1024,
  FrodoKEM-1344-SHAKE and ECDH P-384, in the published source of the
  package ic-hpke. These constructions combine only algorithms listed here.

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
                             AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305;
                             HPKE base and PSK modes (RFC 9180) with the KEMs
                             MLKEM768-P256, MLKEM1024-P384, ML-KEM-512,
                             ML-KEM-768, ML-KEM-1024 or X-Wing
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

Not part of the message. Checked on 2026-12-09 with `git log`, `git show`,
`git diff`, `git ls-tree` and reads of the integrated tree `integrate-0.9d`
at `3820575`: no version bump, no push, no cargo publish, and no network
access.

### Sources

- **Format, wording and the carried-over text:**
  `docs/export/update-0.8.0-as-printed.md` and the 0.8.0 sections of
  `docs/export/notification.md` at `3820575`. The cover lines, the
  regulation citation, the submitter and previous-notification blanks, the
  item block, the publicly-available sentence, the closing statement on
  validation and every functionality row except "Public-key encryption" and
  "Post-quantum" are the 0.8.0 text unchanged. The public-documents
  paragraph adds `MLKEM768-P256` alongside `X-Wing` and `MLKEM1024-P384`.
  The 0.8.0 bullets in "Changes" are replaced by the additions since
  `v0.8.0`.
- **The package list:** `git ls-tree --name-only crates/` at `v0.8.0`
  (`77eecb0`) and at `3820575` gives the same twenty-six directories. The
  only manifest diff across `Cargo.toml` and `crates/*/Cargo.toml` between
  `v0.8.0` and `3820575` is adding `ic-core = { workspace = true,
  default-features = false }` to `crates/ic-json/Cargo.toml` (`7199815`).
  The workspace `version` remains `0.8.0` and `publish = true`. The URLs
  are in the 0.8.0 notice's order. None was fetched.
- **MLKEM768-P256 and HPKE additions:** `778868e` and reads of
  `crates/ic-hpke/src/mlkem768_p256.rs`, `crates/ic-hpke/src/pq.rs`,
  `crates/ic-hpke/src/lib.rs`, `crates/ic-hpke/src/p256.rs` and
  `crates/ic-hpke/src/p384.rs` at `3820575`. `crates/ic-hpke/src/mlkem768_p256.rs`
  and `crates/ic-ec/src/nist/p521_58/ifma.rs` are the only new source files
  under `crates/*/src/` since `v0.8.0`.
- **New public items:** an added-lines scan of `git diff -U0 v0.8.0 3820575
  -- crates/*/src/` for `pub` items outside tests. Besides the `ic-hpke`
  additions, NIST EC `generate` (`509364f`), ML-DSA `PreparedVerifyingKey`
  and `PreparedSigningKey` (`d1d39d4`, `fc202e3`), `ic-core::codec`
  Base64url (`3f1c842`) and `ic-json`'s `Zeroize` / `parse_strict`
  (`7199815`), the remaining hits are `#[doc(hidden)]` internal hooks
  (`ic_hash` HMAC/XOF fast paths), `ct-probes`-gated wrappers (`ic_ec`),
  crate-private (`pub(crate)` / `pub(super)`) helpers and `ic_fips`'s
  `TEST_COUNT` (159, was 155; 96 approved-only unchanged).
- **Self-tests, ontology and CT probes:** `crates/ic-fips/src/selftest.rs`,
  `crates/ic-ontology/src/{registry,assumptions,select}.rs` (`778868e`),
  `docs/FIPS.md` and `575e37e`.

### Not verified

- **No external document was looked up:** not
  `draft-irtf-cfrg-concrete-hybrid-kems-04`,
  `draft-irtf-cfrg-hybrid-kems-12`, `draft-ietf-hpke-pq-05`,
  `draft-ietf-hpke-hpke-06`, RFC 9180, FIPS 186-5 or the IANA HPKE
  registry. The draft revisions, section numbers and KEM identifiers are
  the repository's.
- **Every row carried over from the 0.8.0 notice** is carried over
  unverified, including the FrodoKEM `draft-longa-cfrg-frodokem-03`
  citation that the maintainer explicitly kept when sending the 0.8.0
  notice.
- **Whether the two interface-only bullets belong in `CHANGES`** (NIST
  curve `generate` and ML-DSA prepared keys) is the maintainer's call. The
  0.7.0 and 0.8.0 notices included interface-only additions over existing
  primitives, so the same is done here; delete either or both if you prefer
  to list only the KEM and HPKE functionality additions.
- **Tree coverage:** drafted against `integrate-0.9d` at `3820575`, which
  merges Waves 1–3 (`integrate-0.9c` at `cec85ea`) plus `ct-probes-09c`
  (`575e37e`). Printed for the maintainer and reported sent against
  `3820575` (draft commit `23c47ed`); only this notification record and
  the 0.9.0 version/documentation bump follow before `v0.9.0`, adding no
  package, algorithm or public cryptographic function.
