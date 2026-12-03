# Updated notification for 0.5.0: DRAFT, not yet printed or sent

A draft of an updated notification under 15 CFR §742.15(b), written by this
agent on 2026-12-03 for IronCrypto 0.5.0. **It has not been printed for the
maintainer and nothing in it has been sent.** The maintainer chose "Print
updated notice"; this is the text to be printed once they have seen it. When
it is printed, this file is renamed to say so, as
`update-0.4.0-as-printed.md` was, and whether and when it was sent, and to
whom, is recorded in `docs/export/notification.md` only as the maintainer
reports it. The contact fields and the date of the previous notification are
the maintainer's to fill in and are not inferred here.

`docs/EXPORT.md` and `docs/export/notification.md` are left as they were.

## Why an update

On 2026-12-03 the maintainer chose to cut 0.5.0 from the work done so far and,
asked about the export notice, chose "Print updated notice". What 0.5.0
changes:

- **A new location.** It adds one package, `ic-xmss`, so there are now
  twenty-three crates.io packages. The GitHub repository is unchanged.
- **New cryptographic functionality**, taken from `CHANGELOG.md` under 0.5.0,
  Added, and checked against the code (see "Checked against" below):
  - **XMSS and XMSS^MT signature verification** (RFC 8391), under the
    parameter sets NIST SP 800-208 approves: SHA-256, SHA-256/192,
    SHAKE256/256 and SHAKE256/192. Verification only; there is no signing.
    In the new package `ic-xmss`.
  - **X448** key agreement (RFC 7748).
  - **Two hybrid KEMs** from IETF Internet-Drafts: X-Wing
    (draft-connolly-cfrg-xwing-kem-11), ML-KEM-768 and X25519 under a
    SHA3-256 combiner; and MLKEM1024-P384
    (draft-irtf-cfrg-concrete-hybrid-kems-04), ML-KEM-1024 and ECDH on P-384
    under a SHA3-256 combiner. They use only ML-KEM, X25519, P-384 and
    SHA3-256, all already listed.
  - **RSA-OAEP** (RFC 8017) with SHA-256, SHA-384 or SHA-512 and MGF1 over
    the same hash, for key transport.
  - **Finite-field Diffie-Hellman** over the five RFC 7919 groups, ffdhe2048
    to ffdhe8192, with SP 800-56A Rev. 3's public-key check.
  - **AES modes:** AES-CCM (SP 800-38C, RFC 3610), AES-SIV (RFC 5297) and
    AES-OCB3 (RFC 7253) as AEADs, each with AES-128, AES-192 or AES-256; and
    XTS-AES-128 and XTS-AES-256 (SP 800-38E, IEEE 1619-2018), unauthenticated,
    for storage.
  - **ECDSA and ECDH on more curves:** secp256k1 (SEC 2 v2.0) and
    brainpoolP256r1, brainpoolP384r1 and brainpoolP512r1 (RFC 5639).
  - **In the TLS provider for rustls:** hybrid key exchange in TLS 1.3 over
    the groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 (RFC
    10024); ECDSA P-521 with SHA-512 signatures; and a session-ticket
    encrypter under AES-256-GCM. These use only primitives already listed.
- **New interfaces with no new primitive:** HMAC-SHA-224 and
  HMAC-SHA-512/224, and PBKDF2 over four more HMAC PRFs (SHA-224 and
  SHA-512/224 are in the SHA-2 family of FIPS 180-4, and HMAC and PBKDF2 were
  already listed); ML-DSA's external-mu signing and verification (FIPS 204
  section 6.2, already listed); and ontology entries for Argon2d and Argon2i,
  which were implemented before and are covered by the previous notice's
  "Argon2 (RFC 9106 ...)".
- **No change in kind:** speedups (AES modes on 512-bit VAES,
  ChaCha20-Poly1305 and Poly1305 on AVX-512, BLAKE2, BLAKE3, PBKDF2, Argon2,
  X25519 key generation, ECDSA verification, P-521, Ed448 signing) with the
  same outputs; constant-time hardening (the MCDT and Arm DIT guards, clearing
  vector registers, ML-DSA's AVX2 kernels as generated assembly); a fix that
  makes ML-DSA refuse to sign under an out-of-range private key; a switch that
  stops using every algorithm resting on one hardness assumption, which only
  refuses; ontology and recommendation data, advisories, documentation and
  conformance tests; and refusals for RC4, RC2, IDEA, CAST5, SEED, DSA and
  P-192, which are ontology entries that answer with a refusal: none of
  those algorithms is implemented, so they add no functionality.

The text below is complete in itself apart from its blanks.

---

**To:** `crypt@bis.doc.gov`, `enc@nsa.gov`
**Subject:** `Updated notification of publicly available encryption source code — 15 CFR 742.15(b) — IronCrypto`

```text
To the Bureau of Industry and Security and the ENC Encryption Request
Coordinator:

This updates a previous notification under 15 CFR 742.15(b) concerning
IronCrypto, to give its complete current set of internet locations and
cryptographic functionality as of version 0.5.0.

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
  Version:         0.5.0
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
    ic-hpke, ic-pkix, ic-rustls, ic-fips, ic-ontology, ic-json, ic-vectors,
    ic-cli

  These are the twenty-two packages and the repository of the previous
  notification, and one location is added: the package ic-xmss.

  The source code is publicly available at these locations without
  restriction on access and without charge.

CHANGES SINCE THE PREVIOUS NOTIFICATION
  Added since version 0.4.0:
    - XMSS and XMSS^MT signature verification (RFC 8391), under the
      parameter sets of NIST SP 800-208 (SHA-256, SHA-256/192,
      SHAKE256/256, SHAKE256/192), in the new package ic-xmss.
      Verification only.
    - X448 key agreement (RFC 7748).
    - Two hybrid key-encapsulation mechanisms, as specified in public IETF
      Internet-Drafts: X-Wing (draft-connolly-cfrg-xwing-kem-11), ML-KEM-768
      with X25519 and SHA3-256; and MLKEM1024-P384
      (draft-irtf-cfrg-concrete-hybrid-kems-04), ML-KEM-1024 with ECDH P-384
      and SHA3-256. They use only primitives already listed.
    - RSA-OAEP encryption (RFC 8017) with SHA-256, SHA-384 or SHA-512, for
      key transport.
    - Finite-field Diffie-Hellman over the five RFC 7919 groups, ffdhe2048
      to ffdhe8192 (SP 800-56A Rev. 3).
    - AES-CCM (SP 800-38C, RFC 3610), AES-SIV (RFC 5297) and AES-OCB3
      (RFC 7253), each with AES-128, AES-192 or AES-256; XTS-AES-128 and
      XTS-AES-256 for storage (SP 800-38E, IEEE 1619-2018).
    - ECDSA and ECDH on secp256k1 (SEC 2) and on brainpoolP256r1,
      brainpoolP384r1 and brainpoolP512r1 (RFC 5639).
    - In the TLS provider: hybrid key exchange over X25519MLKEM768,
      SecP256r1MLKEM768 and SecP384r1MLKEM1024 (RFC 10024); ECDSA P-521
      with SHA-512 signatures; and session-ticket encryption under
      AES-256-GCM. They use only primitives already listed.
    - HMAC-SHA-224, HMAC-SHA-512/224 and PBKDF2 over further SHA-2 HMACs,
      and ML-DSA's external-mu interface (FIPS 204), which add no new
      primitive.

CRYPTOGRAPHIC FUNCTIONALITY
  IronCrypto implements published algorithms only. It contains no
  proprietary or unpublished cryptographic functionality. Most are
  specified in standards. The rest are specified in public documents:
  XChaCha20-Poly1305, the composite ML-DSA signatures and the X-Wing and
  MLKEM1024-P384 hybrid KEMs in IETF Internet-Drafts; BLAKE3 in its
  authors' specification; bcrypt in a paper (USENIX, 1999), on the
  Blowfish cipher of another (Fast Software Encryption, 1993); and
  yescrypt, used only to verify existing password hashes, in its authors'
  published reference implementation.

    Block cipher and modes   AES-128/192/256 (FIPS 197); CBC, CTR (SP 800-38A);
                             XTS-AES-128 and XTS-AES-256, for storage
                             (SP 800-38E, IEEE 1619-2018);
                             AES Key Wrap and KWP (RFC 3394, RFC 5649)
    AEAD                     AES-GCM (SP 800-38D); AES-GCM-SIV (RFC 8452);
                             AES-CCM (SP 800-38C, RFC 3610), AES-SIV
                             (RFC 5297) and AES-OCB3 (RFC 7253), each with
                             AES-128, AES-192 or AES-256;
                             ChaCha20-Poly1305 (RFC 8439);
                             XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03)
    Hashes and XOFs          SHA-2 family (FIPS 180-4); SHA-3 and SHAKE
                             (FIPS 202); cSHAKE, KMAC, TupleHash,
                             ParallelHash (SP 800-185); BLAKE2b and
                             BLAKE2s (RFC 7693); BLAKE3
    MACs                     HMAC (FIPS 198-1); CMAC (SP 800-38B);
                             KMAC (SP 800-185); Poly1305 (RFC 8439)
    Key derivation           HKDF (RFC 5869); PBKDF2 (SP 800-132);
                             SP 800-108 counter mode; scrypt (RFC 7914);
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
                             RSA PKCS#1 v1.5 and PSS (FIPS 186-5, RFC 8017);
                             finite-field Diffie-Hellman over the RFC 7919
                             groups ffdhe2048 to ffdhe8192 (SP 800-56A)
    Public-key encryption    HPKE base mode (RFC 9180) with DHKEM(X25519,
                             HKDF-SHA256) or DHKEM(P-384, HKDF-SHA384), and
                             AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305;
                             RSA-OAEP with SHA-256, SHA-384 or SHA-512, for
                             key transport (RFC 8017)
    Post-quantum             ML-KEM-512, ML-KEM-768, ML-KEM-1024 (FIPS 203);
                             ML-DSA-44, ML-DSA-65, ML-DSA-87 (FIPS 204);
                             SLH-DSA, all twelve parameter sets, pure and
                             pre-hash (FIPS 205);
                             HSS/LMS signature verification (RFC 8554,
                             RFC 9858, SP 800-208);
                             XMSS and XMSS^MT signature verification
                             (RFC 8391, SP 800-208);
                             composite ML-DSA signatures, ML-DSA-44 or
                             ML-DSA-65 with Ed25519 and SHA-512, and
                             ML-DSA-87 with Ed448 and SHAKE256
                             (draft-ietf-lamps-pq-composite-sigs-19);
                             hybrid KEMs X-Wing, ML-KEM-768 with X25519 and
                             SHA3-256 (draft-connolly-cfrg-xwing-kem-11), and
                             MLKEM1024-P384, ML-KEM-1024 with ECDH P-384 and
                             SHA3-256 (draft-irtf-cfrg-concrete-hybrid-kems-04)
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

What was verified, at the commit that adds this file:

- **The package list:** the twenty-three directories under `crates/`, which
  are the twenty-three `members` of the workspace `Cargo.toml`; ic-xmss is
  the one not in the 0.4.0 notice's list. The list keeps that notice's order,
  with ic-xmss after ic-lms.
- **Each addition** is in `CHANGELOG.md` under 0.5.0, Added, and its public
  path exists in the source: `ic_xmss::verify` and `ic_xmss::verify_mt`;
  `ic_ec::X448`; `ic_hpke::xwing` and `ic_hpke::mlkem1024_p384`;
  `ic_rsa::{OaepSha256, OaepSha384, OaepSha512}`;
  `ic_rsa::{Ffdhe2048, Ffdhe3072, Ffdhe4096, Ffdhe6144, Ffdhe8192}`;
  `ic_cipher::{Aes128Ccm, Aes192Ccm, Aes256Ccm, AesSiv256, AesSiv384,
  AesSiv512, Aes128Ocb3, Aes192Ocb3, Aes256Ocb3, Aes128Xts, Aes256Xts}` (no
  AES-192 XTS); `ic_ec::secp256k1` and `ic_ec::brainpool` with their
  `Ecdsa*`/`Ecdh*` types; in `ic-rustls`, `hybrid_kx.rs`'s three groups,
  `SignatureScheme::ECDSA_NISTP521_SHA512` in `sign.rs`, and
  `ticketer::Ticketer`, which seals with `ic_cipher::Aes256Gcm` through
  `Sealer` under keys from `ic_drbg::Rng::from_os()`; `ic_mac::HmacSha224`
  and `ic_mac::HmacSha512_224`; ML-DSA's `sign_mu` and `verify_mu`.
- **That each is new since 0.4.0:** none of the `ic-rustls` additions
  (`MLKEM1024`, `post_quantum_provider`, `ECDSA_NISTP521`, a ticketer), ML-DSA's
  `sign_mu`/`verify_mu`, or `HmacSha224`/`HmacSha512_224` appears in the
  source at `2ae9912`, the 0.4.0 release; `ic-xmss` did not exist there.
  Argon2d and Argon2i (`Variant::Argon2d`, `Variant::Argon2i`) did, which is
  why they are not listed as new.
- **The spec citations** are the ones `CHANGELOG.md` and the module comments
  give: RFC 8391 and SP 800-208 (`ic-xmss/src/lib.rs`); RFC 7748
  (`ic-ec/src/x448.rs`); draft-connolly-cfrg-xwing-kem-11
  (`ic-hpke/src/xwing.rs`); draft-irtf-cfrg-concrete-hybrid-kems-04
  (`ic-hpke/src/mlkem1024_p384.rs`, which also names the CG framework of
  draft-irtf-cfrg-hybrid-kems-12); RFC 8017 (`ic-rsa/src/oaep.rs`); RFC
  7919 and SP 800-56A Rev. 3 (`ic-rsa/src/ffdh.rs`); SP 800-38C and RFC
  3610, RFC 5297, RFC 7253, SP 800-38E and IEEE 1619-2018 (the heads of
  `ic-cipher/src/{ccm,siv,ocb3,xts}.rs`); SEC 2 v2.0 section 2.4.1
  (`ic-ec/src/secp256k1.rs`); RFC 5639 (`ic-ec/src/brainpool.rs`); RFC
  10024 (`ic-rustls/src/hybrid_kx.rs`).
- **The refused legacy algorithms** have no implementation: no RC4, RC2,
  IDEA, CAST5, SEED or DSA type exists under `crates/`.

Carried over unverified: every row of the 0.4.0 notice that this one does not
change, the licence line, and the RFC and SP numbers it gave. The citations
above were matched to what the repository says, not checked against the
documents themselves: in particular RFC 10024 and the two Internet-Draft
revisions were not looked up at the RFC Editor or the IETF datatracker,
since this was prepared offline.
