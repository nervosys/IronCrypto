# Updated notification for 0.6.0: the text printed, reported sent

The text of an updated notification under 15 CFR §742.15(b), drafted by this
agent on 2026-12-04 for IronCrypto 0.6.0 from the integrated tree (branch
`integrate-0.6`, checked at `ca838b9`, first verified at `55837f8`), whose
manifests still read 0.5.0, and printed for the maintainer that day. The
maintainer then wrote "sent". **This is the text as printed, with its blanks,
not the message as sent**: the contact fields and the date of the previous
notification are the maintainer's to fill in and are not inferred here.
Whether and when it was sent, and to whom, is recorded in
`docs/export/notification.md` only as the maintainer reports it.

After `ca838b9`, two commits were made on `integrate-0.6`: `10c0f32`, a test
that every Ed25519 encoding with a y field of p or more fails to decode, and
`42e8f00`, a comment on that test. Neither changes a public item, a package,
a manifest or the functionality listed.

`docs/EXPORT.md` is left as it was.

## Why an update

0.6.0 adds two packages and new cryptographic functionality. What it changes:

- **New locations.** It adds two packages, `ic-ratchet` and `ic-ffi`, so there
  are now twenty-five crates.io packages. Every workspace member inherits the
  workspace's `publish = true`, so all twenty-five will be on crates.io. The
  GitHub repository is unchanged.
- **New material in the repository, not published elsewhere.**
  `bindings/react-native/`, a React Native module skeleton over `ic-ffi`: the
  TypeScript API, Kotlin and Swift glue, a module map and build scripts. Its
  `package.json` is `"private": true` and its README says it is unbuilt,
  untested and not published to npm. It implements no cryptography: every
  operation calls `ic-ffi`. It sits in the GitHub repository, which the
  notice already lists, so no location is added for it.
- **New cryptographic functionality**, taken from `CHANGELOG.md` under
  Unreleased (to become 0.6.0), Added, and checked against the code (see
  "Checked against" below):
  - **Two key-derivation functions from SP 800-135 Rev. 1:** the SSH KDF
    (RFC 4253 section 7.2, SP 800-135 section 5.2) and the ANSI X9.63 KDF
    (SP 800-135 section 4.1), each over SHA-224, SHA-256, SHA-384 or
    SHA-512. There is no SHA-1. The SSH KDF's tests use a SHA-1 of their own,
    compiled only under `#[cfg(test)]`.
  - **`chacha20-poly1305@openssh.com`**, SSH's packet cipher, built from the
    library's existing ChaCha20 and Poly1305 (OpenSSH's
    `PROTOCOL.chacha20poly1305`; draft-ietf-sshm-chacha20-poly1305-04).
  - **HPKE with DHKEM(P-256, HKDF-SHA256)** (RFC 9180, KEM `0x0010`), base
    mode, over AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305.
  - **Four composite ML-KEM + ECDH KEMs** (draft-ietf-lamps-pq-composite-kem-23)
    under a SHA3-256 combiner: ML-KEM-768 with ECDH P-256 or P-384, and
    ML-KEM-1024 with ECDH P-384 or P-521. They use only ML-KEM, ECDH on NIST
    curves and SHA3-256, all already listed.
  - **A composite ML-DSA-87 + ECDSA P-384 signature**,
    `id-MLDSA87-ECDSA-P384-SHA512` (draft-ietf-lamps-pq-composite-sigs-19),
    whose ECDSA half is `ecdsa-with-SHA384`. The draft was already cited.
  - **RSA moduli up to 8192 bits.** 0.5.0 accepted 2048 to 4096. Signing,
    verification, OAEP and key generation now take 2048 to 8192 bits, and
    generated keys come in steps of 128 bits.
  - **Messaging protocols, in the new package `ic-ratchet`:** PQXDH with
    ML-KEM-1024, and the Double Ratchet with header encryption, its Sparse
    Post-Quantum Ratchet and the Triple Ratchet over the ML-KEM Braid. All
    are built from Signal's published specifications, with deviations the
    crate documents, and are not wire-compatible with Signal. The package
    also adds sealed sender, device provisioning, safety numbers and signed
    identity sets, which are IronCrypto's own constructions, published in its
    source and `docs/RATCHET.md`. There are two suites. The default uses ECDH
    P-384, ECDSA P-384 with SHA-384, SHA-512 and AES-256-GCM, with sealed
    sender and provisioning over MLKEM1024-P384. The other uses X25519,
    Ed25519, SHA-256 and ChaCha20-Poly1305, with sealed sender over X-Wing.
    Every primitive in either suite is already listed.
- **A new interface with no new primitive.** `ic-ffi` is a C ABI, with
  optional hand-declared JNI entry points, over ML-DSA-87, ECDSA P-384 with
  SHA-384, the two side by side, their composite, and seeds from the
  library's DRBG. It implements no cryptography: each call goes into
  `ic-mldsa`, `ic-ec`, `ic-sig` or `ic-drbg`. It is listed in the notice
  because it is a new package, and the table gives it one line.
- **Other new interfaces with no new primitive:**
  - `Sealer::derive` and `Opener::derive`, which take per-store session keys
    from HKDF-SHA-384.
  - ML-KEM's two-part encapsulation, `encapsulate1` and `encapsulate2`, whose
    combined output equals `encapsulate`'s, byte for byte.
  - HPKE recipient keys held in hardware (`DhPrivate`,
    `setup_receiver_with`).
  - `EcdhP256::validate_public_key` and `EcdhP384::validate_public_key`, the
    existing ECDH peer-key checks exposed on their own.
  - Self-tests and ontology entries for AES Key Wrap at 192-bit keys and KWP
    at 128-bit keys. All six KW and KWP types were already public in 0.5.0.
  - In the TLS provider, new configurations (`cnsa2_provider`,
    `client_provider`, `compat_provider`) and a connection report
    (`diagnostics`). They use only groups, suites and signature schemes the
    provider already had.
- **No change in kind:**
  - Defaults that now choose different algorithms already listed: what
    `recommend` answers, what the TLS provider offers by default, and the
    `Rng` default, which is now HMAC_DRBG over SHA-512 rather than SHA-256.
    Both DRBGs were in 0.5.0.
  - Speedups with the same outputs: X448, Ed448 verification and P-521 on
    MULX/ADX; ML-DSA signing on AVX2.
  - ML-KEM's AVX2 kernels rewritten as generated assembly, at the same speed
    and with the same outputs.
  - AES-NI kernels rewritten so that they leave no copies of secrets on the
    stack, with the same outputs.
  - A fix that makes RSA-OAEP decryption refuse a ciphertext outside
    1 < c < n - 1 (SP 800-56B Rev. 2, 7.1.2.1).
  - The assumption-disabling switch now holds outside FIPS mode as well; it
    only refuses.
  - Ontology and recommendation data, documentation and tests.
  - The OS entropy source on iOS (`SecRandomCopyBytes`) and Android
    (`getrandom(2)`, `/dev/urandom` where the kernel lacks it), from the
    mobile-targets merge (`ic-core/src/entropy.rs`). Listed in the notice
    as a platform change that adds no cryptographic functionality.

The text below is complete in itself apart from its blanks.

---

**To:** `crypt@bis.doc.gov`, `enc@nsa.gov`
**Subject:** `Updated notification of publicly available encryption source code — 15 CFR 742.15(b) — IronCrypto`

```text
To the Bureau of Industry and Security and the ENC Encryption Request
Coordinator:

This updates a previous notification under 15 CFR 742.15(b) concerning
IronCrypto, to give its complete current set of internet locations and
cryptographic functionality as of version 0.6.0.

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
  Version:         0.6.0
  Description:     An open-source cryptographic library written in Rust,
                   distributed as source code, with a command-line tool.
  Classification:  ECCN 5D002 (encryption source code)
  Licence:         AGPL-3.0-or-later, with a separate commercial option

INTERNET LOCATIONS
  Source repository:
    https://github.com/nervosys/IronCrypto

  Source packages on crates.io, the Rust package registry, each at
  https://crates.io/crates/<name>:
    ironcrypto, ic-core, ic-hash, ic-mac, ic-cipher, ic-kdf, ic-drbg,
    ic-ec, ic-rsa, ic-mlkem, ic-mldsa, ic-slhdsa, ic-lms, ic-xmss, ic-sig,
    ic-hpke, ic-ratchet, ic-pkix, ic-rustls, ic-ffi, ic-fips, ic-ontology,
    ic-json, ic-vectors, ic-cli

  These are the twenty-three packages and the repository of the previous
  notification, and two locations are added: the packages ic-ratchet and
  ic-ffi.

  The source code is publicly available at these locations without
  restriction on access and without charge.

CHANGES SINCE THE PREVIOUS NOTIFICATION
  Added since version 0.5.0:
    - Key derivation: the SSH KDF (RFC 4253 section 7.2, SP 800-135 Rev. 1
      section 5.2) and the ANSI X9.63 KDF (SP 800-135 Rev. 1 section 4.1),
      each over SHA-224, SHA-256, SHA-384 or SHA-512.
    - chacha20-poly1305@openssh.com, the SSH packet cipher, built from
      ChaCha20 and Poly1305 (draft-ietf-sshm-chacha20-poly1305-04).
    - HPKE base mode with DHKEM(P-256, HKDF-SHA256) (RFC 9180).
    - Four composite key-encapsulation mechanisms, as specified in the
      public IETF Internet-Draft draft-ietf-lamps-pq-composite-kem-23:
      ML-KEM-768 with ECDH P-256 or P-384, and ML-KEM-1024 with ECDH P-384
      or P-521, under a SHA3-256 combiner. They use only primitives already
      listed.
    - A composite signature of ML-DSA-87 and ECDSA P-384,
      id-MLDSA87-ECDSA-P384-SHA512 (draft-ietf-lamps-pq-composite-sigs-19,
      since published as RFC 10073).
    - RSA moduli from 2048 up to 8192 bits, where the previous version
      stopped at 4096.
    - Messaging protocols, in the new package ic-ratchet: PQXDH with
      ML-KEM-1024, the Double Ratchet, its Sparse Post-Quantum Ratchet and
      the Triple Ratchet over the ML-KEM Braid, built from Signal's
      published specifications; and sealed sender and device provisioning
      constructions published in the source. They use only primitives
      already listed.
    - A C-language interface, with optional Java Native Interface entry
      points, in the new package ic-ffi, over ML-DSA-87, ECDSA P-384 and
      their composite signature. It implements no cryptography of its own.
    - Builds for iOS and Android, which draw operating-system randomness
      from SecRandomCopyBytes on iOS and the getrandom(2) system call on
      Android. This adds no cryptographic functionality.
    - Interfaces that add no new primitive: session keys derived per store
      with HKDF-SHA-384, two-part ML-KEM encapsulation, HPKE recipient keys
      held in hardware, and new configurations of the TLS provider.

CRYPTOGRAPHIC FUNCTIONALITY
  IronCrypto implements published algorithms only. It contains no
  proprietary or unpublished cryptographic functionality. Most are
  specified in standards. The rest are specified in public documents:
  XChaCha20-Poly1305, SSH's chacha20-poly1305@openssh.com, the composite
  ML-DSA signatures, the composite ML-KEM KEMs and the X-Wing and
  MLKEM1024-P384 hybrid KEMs in IETF Internet-Drafts; PQXDH, the Double
  Ratchet with its Sparse Post-Quantum and Triple Ratchets, and the ML-KEM
  Braid in Signal's published specifications; BLAKE3 in its authors'
  specification; bcrypt in a paper (USENIX, 1999), on the Blowfish cipher
  of another (Fast Software Encryption, 1993); yescrypt, used only to
  verify existing password hashes, in its authors' published reference
  implementation; and the messaging package's sealed-sender and
  device-provisioning constructions, which combine only algorithms listed
  here, in the package's published source.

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
                             ECDSA P-384 and SHA-512
                             (draft-ietf-lamps-pq-composite-sigs-19);
                             hybrid KEMs X-Wing, ML-KEM-768 with X25519 and
                             SHA3-256 (draft-connolly-cfrg-xwing-kem-11), and
                             MLKEM1024-P384, ML-KEM-1024 with ECDH P-384 and
                             SHA3-256 (draft-irtf-cfrg-concrete-hybrid-kems-04);
                             composite KEMs, ML-KEM-768 with ECDH P-256 or
                             P-384 and ML-KEM-1024 with ECDH P-384 or P-521,
                             each with SHA3-256
                             (draft-ietf-lamps-pq-composite-kem-23)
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

The checks below were made on 2026-12-04 at `55837f8` (branch `integrate-0.6`,
worktree `E:/build/ic-wt-int06`), and re-checked the same day at `ca838b9`.
Between the two, `crates/` changed in three files only: `ic-core/src/entropy.rs`
(the iOS and Android entropy sources, now listed), `ic-core/src/mcdt.rs` (a
lint attribute) and `ic-ec/src/x448.rs` (test gating). No public item, package,
manifest or binding was added or changed. The 0.5.0 baseline is the tag `v0.5.0`. The
tag is commit `684d474`, the notice-as-printed commit, whose child `1338883`
(origin/master, "record the 0.5.0 publication") changes only `README.md` and
`docs/export/notification.md`. The two have the same source, so "absent at
0.5.0" below means absent from `crates/` at `v0.5.0`. Only git and read
commands were used, with no build and no network.

### The package list

- `Cargo.toml` `members` lists twenty-five crates.
- `crates/` holds the same twenty-five directories.
- At `v0.5.0`, `crates/` held twenty-three. The difference is exactly
  `ic-ffi` and `ic-ratchet`.
- Publishability:
  - The workspace sets `publish = true`.
  - Every one of the twenty-five manifests has `publish.workspace = true`,
    and none sets its own value. `every_crate_publishes_together` in
    `crates/ic-cli/src/sbom.rs` enforces this.
  - No member is `publish = false`, so all twenty-five are listed.
- The list keeps the 0.5.0 notice's order. `ic-ratchet` comes after
  `ic-hpke`, which it builds on, and `ic-ffi` after `ic-rustls`.
- `bindings/react-native/`:
  - It is absent at `v0.5.0`.
  - Its `package.json` has `"private": true` and its README says it is
    unpublished. Its tracked files are all text, with no binaries.
  - A grep for platform crypto APIs (`javax.crypto`, `MessageDigest`,
    `CryptoKit`, `SecKey`, `subtle`, `createHash`) found nothing.

### Each addition, by public path and module-head citation

| addition | public path | citation in the source | at v0.5.0 |
|---|---|---|---|
| SSH KDF | `ic_kdf::ssh::derive`, `ic_kdf::ssh::Letter`, over `ic_kdf::Sha2` (Sha224/256/384/512) | RFC 4253 section 7.2, SP 800-135 Rev. 1 section 5.2 (`ic-kdf/src/ssh.rs`); SHA-1 only inside `#[cfg(test)] mod tests` | no `pub mod ssh` |
| X9.63 KDF | `ic_kdf::x963::derive` | SP 800-135 Rev. 1 section 4.1; RFC 5753, RFC 8418 as uses (`ic-kdf/src/x963.rs`) | no `pub mod x963`; the one `x963` hit is a SHA-2 constant |
| OpenSSH AEAD | `ic_cipher::openssh::ChaCha20Poly1305` (`new`, `decrypt_length`, `seal`, `open`) | OpenSSH `PROTOCOL.chacha20poly1305` rev. 1.5 and draft-ietf-sshm-chacha20-poly1305-04 (`ic-cipher/src/openssh.rs`) | no `openssh` anywhere in `crates/` |
| HPKE P-256 | `ic_hpke::p256` (`KeyPair`, `setup_sender`, `setup_receiver`) | RFC 9180, KEM `0x0010` (`ic-hpke/src/p256.rs`); `ic-hpke/src/lib.rs`: "Base mode only" | no `pub mod p256` |
| hardware recipient keys | `ic_hpke::DhPrivate`, `ic_hpke::setup_receiver_with` | `ic-hpke/src/lib.rs` | neither exists |
| ECDH key validation | `ic_ec::EcdhP256::validate_public_key`, `EcdhP384::validate_public_key` (`ic-ec/src/nist/ecdh.rs`) | SP 800-56A | no `pub fn validate_public_key` |
| composite KEMs | `ic_hpke::composite_kem::{CompositeKem, generate, encapsulate, decapsulate, validate_public_key}`; `CompositeKem::{MlKem768EcdhP256, MlKem768EcdhP384, MlKem1024EcdhP384, MlKem1024EcdhP521}` | draft-ietf-lamps-pq-composite-kem-23, OIDs 1.3.6.1.5.5.7.6.59/60/63/66, SHA3-256 combiner (`ic-hpke/src/composite_kem.rs`) | no `composite_kem`, no `pq-composite-kem` |
| composite signature | `ic_sig::composite::Composite::MlDsa87EcdsaP384Sha512` | draft-ietf-lamps-pq-composite-sigs-19, OID 1.3.6.1.5.5.7.6.49, ECDSA half `ecdsa-with-SHA384` (`ic-sig/src/composite.rs`) | absent; 0.5.0 had only the three EdDSA composites |
| RSA to 8192 | `ic_rsa::MAX_MODULUS_BITS = 8192`; `generate` takes multiples of 128 (`ic-rsa/src/key.rs`) | `ic-rsa/src/lib.rs` "Sizes" | `MAX_MODULUS_BITS = 4096` |
| messaging | `ic_ratchet::{Session, SoftwareIdentity, PrekeyStore, IdentitySet, Suite, SuitePolicy}`, modules `pqxdh`, `dr`, `spqr`, `braid`, `sealed`, `provision`, `set`; facade `ironcrypto::ratchet` | Signal's PQXDH rev. 3, Double Ratchet rev. 4 (Sparse Post-Quantum Ratchet section 5, Triple Ratchet section 6), ML-KEM Braid rev. 1 (`ic-ratchet/src/lib.rs`); sealed sender and provisioning: "IronCrypto's own construction" (`sealed.rs`, `provision.rs`) | crate absent |
| C ABI | `ic-ffi`, library `ironcrypto_ffi`; 20 C functions in `crates/ic-ffi/include/ironcrypto_ffi.h` (`ic_mldsa87_*`, `ic_p384_*`, `ic_mldsa87_p384_*`, `ic_composite_*`, `ic_random_seed`, `ic_ffi_abi_version`, `ic_ffi_version`, `ic_ffi_capabilities`); JNI in `src/jni.rs` behind feature `jni` | `ic-ffi/src/lib.rs`: "It implements no cryptography" | crate absent |
| no-new-primitive interfaces | `ic_cipher::Sealer::derive`, `Opener::derive`; ML-KEM `encapsulate1`, `encapsulate2` (`ic-mlkem/src/scheme.rs`); `ic_rustls::{cnsa2_provider, client_provider, compat_provider, diagnostics}` | `CHANGELOG.md` | none present |

### Primitives the new code uses

- **`ic-ratchet`'s imports** are `ic_mlkem::MlKem1024`,
  `ic_hpke::{mlkem1024_p384, xwing}`, `ic_ec::{EcdhP384, EcdsaP384Sha384,
  X25519, Ed25519}`, `ic_cipher::{Aes256Gcm, ChaCha20Poly1305, Sealer}`,
  `ic_hash::{Sha256, Sha384, Sha512, Sha3_256}`, `ic_mac::{HmacSha256,
  HmacSha512}`, `ic_kdf::Hkdf` and `ic_pkix`. All are listed already.
- **`ic-ffi`** depends only on `ic-core`, `ic-ec`, `ic-mldsa`, `ic-sig` and
  `ic-drbg`. Its header exposes signatures and a seed draw, and no
  encryption.
- **The TLS provider** names no new `SignatureScheme`, `NamedGroup` or
  cipher suite in `sign.rs`, `verify.rs`, `kx.rs`, `hybrid_kx.rs` or
  `lib.rs`. A diff against `v0.5.0` shows that `ED448` and `ML_DSA_87`
  appear in `sign.rs` only inside a test, as schemes the CNSA key provider
  must refuse. TLS 1.2 ECDHE with AES-GCM and ChaCha20-Poly1305 was there
  at 0.5.0.
- **The other modified crates** add no new public items: `ic-mldsa`,
  `ic-ec` (only `adx` probe re-exports), `ic-cipher`'s AES files,
  `ic-mlkem`'s `kem1024.rs`/`lib.rs`, `ic-sig`'s `lib.rs`/`signer.rs`,
  `ic-hpke`'s `p384.rs`/`mlkem1024_p384.rs`, and `ic-cli` (the
  `recommend --compat` flag only). `ic-fips` and `ironcrypto` add only
  `assumption_allowed`, `check_assumptions`, `recommend` and re-exports.
- **No refusal entries:** the new ontology ids are entries for the
  implemented additions and constraints on them.

### Integrator items that were not new

- **AES-KW at 192-bit keys and AES-KWP at 128-bit keys.** At `v0.5.0`,
  `ic-cipher/src/keywrap.rs` already instantiated
  `key_wrap!(Aes192Kw, Aes192Kwp, ...)` and
  `key_wrap!(Aes128Kw, Aes128Kwp, ...)`, and `ic-cipher/src/lib.rs`
  re-exported all six types. 0.6.0 adds only `impl SelfTest for Aes192Kw`
  and `impl SelfTest for Aes128Kwp` and ontology entries. The 0.5.0 table's
  "AES Key Wrap and KWP" already covered them, so they are listed here as an
  interface change, not as new functionality.
- **The `Rng` default.** `HmacDrbgSha512` was exported at `v0.5.0`
  (`ic-drbg/src/lib.rs`). Only the default changed, so this is listed
  under "No change in kind".

### Carried over unverified, and not confirmed

- **Carried over unverified:** every row of the 0.5.0 notice that this one
  does not change; the licence line; and the RFC, SP and draft numbers it
  gave.
- **The citations were matched to the repository, not to the documents.**
  Nothing was looked up at the RFC Editor, the IETF datatracker, NIST or
  signal.org, since this was prepared offline. That covers
  draft-ietf-lamps-pq-composite-kem-23, draft-ietf-sshm-chacha20-poly1305-04,
  the revisions of Signal's specifications, and the composite OIDs.
- **Signal's specifications as public domain.** The statement that they are
  public domain is the crate documentation's, quoting the documents as
  fetched on 2026-12-03. It was not re-checked.
- **Correctness was not checked.** The test claims in `CHANGELOG.md` (CAVP,
  Wycheproof, Appendix vectors) were not re-run, because no cargo was
  used. Whether the code is correct does not change what the notice must
  list.
