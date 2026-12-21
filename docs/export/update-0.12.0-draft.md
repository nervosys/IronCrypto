# IronCrypto 0.12.0 notification: DRAFT, NOT SENT

A draft of an updated notification under 15 CFR §742.15(b), for the
maintainer to review, complete and send before 0.12.0 is published.
**Nothing in this file has been sent.** Once it is, rename it to
`update-0.12.0-as-printed.md`, say so at the top, and record the sending in
`notification.md`.

It starts from the [0.11.0 notice](update-0.11.0-as-printed.md): the same
repository and twenty-six crates.io packages, no location added. It adds
the FrodoKEM-640 and FrodoKEM-976 sets and eFrodoKEM, and the experimental
information-theoretic constructions, which are in the published source
even though no default build compiles them.

Whether these additions need a notice at all is the maintainer's call;
`docs/EXPORT.md` sets out why §742.15(b) may not apply, and that reading
has not been relied on without counsel.

[Previous notice](update-0.11.0-as-printed.md) · [Release records](notification.md) · [Resilience checklist](../RESILIENCE.md)

---

**To:** `crypt@bis.doc.gov`, `enc@nsa.gov`
**Subject:** `Updated notification of publicly available encryption source code — 15 CFR 742.15(b) — IronCrypto`

```text
To the Bureau of Industry and Security and the ENC Encryption Request
Coordinator:

This updates a previous notification under 15 CFR 742.15(b) concerning
IronCrypto, to give its complete current set of internet locations and
cryptographic functionality as of version 0.12.0.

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
  Version:         0.12.0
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
  Since version 0.11.0, the ic-frodokem package has added FrodoKEM-640 and
  FrodoKEM-976, each with SHAKE or AES, and eFrodoKEM, the variant for
  ephemeral keys, at all three sizes, from the published
  draft-longa-cfrg-frodokem-04. FrodoKEM-1344 was already listed.

  The ic-core and ironcrypto packages have added, in their source but
  compiled only when the builder passes an explicit compiler flag, and
  absent from every default build: a one-time-pad channel between peers
  provisioned offline, each frame authenticated by a one-time
  Wegman-Carter authenticator built on binary Toeplitz universal hashing
  (Wegman and Carter, 1981); seeded randomness extraction by a binary
  Toeplitz matrix; and threshold splitting of pad material with the
  Shamir scheme already listed. They are marked experimental and not for
  real messages.

  The other changes correct existing code or documentation, or add
  entries to the library's descriptive registry; they add no
  cryptographic functionality.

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
  ic-hpke. The experimental information-theoretic constructions follow
  Wegman and Carter (Journal of Computer and System Sciences, 1981), with
  a wire format published in the source. These constructions combine only
  algorithms listed here.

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
    Legacy identifiers       SHA-1 (FIPS 180-4) with collision detection
                             for existing public identifiers only
                             (Stevens and Shumow, USENIX Security 2017)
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
                             FrodoKEM-640, FrodoKEM-976 and FrodoKEM-1344,
                             each with SHAKE or AES, and eFrodoKEM at the
                             same sizes (draft-longa-cfrg-frodokem-04);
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
    Information-theoretic    Experimental, compiled only with an explicit
    (experimental)           compiler flag: a one-time pad with a one-time
                             Wegman-Carter authenticator over binary
                             Toeplitz universal hashing (Wegman and Carter,
                             1981); seeded extraction by a binary Toeplitz
                             matrix; threshold splitting of pad material by
                             the Shamir scheme above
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
