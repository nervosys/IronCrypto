# Test vectors

Files here are read by the test suite at run time. Drop one in and the matching
test starts checking against it; leave it out and that test prints a skip
notice and passes.

That arrangement exists for a specific reason. Algorithms are registered
`experimental` rather than `available` when they are implemented and have never
been checked against values produced by something other than themselves.
Supplying a file is what closes that gap, and it takes no code.

The table covers the entries promoted using this loader. The experimental
offline primitives have separate [test and review requirements](../docs/RESILIENCE.md).


| algorithm | vectors | cases |
|---|---|---|
| `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` | ACVP `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` | for each: 25 key generation, 25 encapsulation |
| `ml-dsa-65` | ACVP `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` | 25 key generation, 15 deterministic and 15 hedged signatures |
| `aes-128-gcm-siv`, `aes-256-gcm-siv` | RFC 8452 appendix C | all 50, across C.1, C.2 and C.3 |

Every case in each set, not a selection. Choosing cases is how a vector file
comes to prove that the cases which pass, pass.

None of it required code. The files were dropped in and the tests that were
already written started checking against them, which is what this directory is
for.

## Format

```json
{
  "algorithm": "aes-kw",
  "source": "RFC 3394 sections 4.1 through 4.6",
  "cases": [
    { "key": "000102...", "pt": "00112233...", "ct": "1fa68b..." }
  ]
}
```

Every value is a hex string. Whitespace inside one is ignored, so vectors can
be pasted in the layout the source document uses. Which fields a case needs
depends on the algorithm — see the table below.

A file that is present but malformed fails the run rather than being skipped.
Someone went to the trouble of providing it, and quietly ignoring it would waste
that effort in the most confusing way available.

## Files the tests look for

| file | fields per case | where to get it |
|---|---|---|
| `aes-kw.json` | `key`, `pt`, `ct` | RFC 3394 section 4. **Bundled** — this one is in the repository, and is what proves the harness itself works |
| `aes-gcm-siv.json` | `key`, `nonce`, `aad`, `pt`, `ct` (ciphertext with the tag appended) | RFC 8452 Appendix C |
| `aes-ccm.json` | `key`, `nonce`, `aad`, `pt`, `ct`, `tag`, `source`, `result` | RFC 3610 section 8, SP 800-38C appendix C.1 to C.3, Wycheproof `aes_ccm_test.json`. **Bundled**, from `scripts/gen_aead_modes_vectors.py` |
| `aes-siv.json` | `key`, `ad`, `pt`, `ct` (the SIV, then the ciphertext), `source`, `result` | RFC 5297 appendix A.1, Wycheproof `aes_siv_cmac_test.json`. **Bundled** |
| `aes-ocb3.json` | `key`, `nonce`, `aad`, `pt`, `ct`, `tag`, `source`, `result` | RFC 7253 appendix A. **Bundled** |
| `aes-xts.json` | `key`, `tweak`, `pt`, `ct`, `source`, `result`; CAVP records add `direction` and `bits` | IEEE 1619 annex B (Linux `testmgr.h`, Botan `xts.vec`), NIST CAVP XTSGenAES (the .rsp files in `sources/nist-cavp-xts/`), Wycheproof `aes_xts_test.json`. **Bundled** |
| `ml-kem-768-keygen.json` | `d`, `z`, `ek`, `dk` | ACVP `ML-KEM-keyGen-FIPS203`, `AFT` groups. **Bundled** |
| `ml-kem-768-encap.json` | `ek`, `m`, `c`, `k` | ACVP `ML-KEM-encapDecap-FIPS203`, encapsulation `AFT` groups. **Bundled** |
| `ml-kem-512-keygen.json`, `ml-kem-1024-keygen.json` | as for 768 | the same file, `ML-KEM-512` and `ML-KEM-1024` groups. **Bundled** |
| `ml-kem-512-encap.json`, `ml-kem-1024-encap.json` | as for 768 | the same file, `ML-KEM-512` and `ML-KEM-1024` groups. **Bundled** |
| `frodokem-640-shake.json`, `frodokem-640-aes.json`, `frodokem-976-shake.json`, `frodokem-976-aes.json`, `frodokem-1344-shake.json`, `frodokem-1344-aes.json`, `efrodokem-640-shake.json`, `efrodokem-640-aes.json`, `efrodokem-976-shake.json`, `efrodokem-976-aes.json`, `efrodokem-1344-shake.json`, `efrodokem-1344-aes.json` | `count`, `seed`, `pk_sha256`, `sk_sha256`, `ct_sha256`, `ss` | The designers' KAT files, github.com/microsoft/PQCrypto-LWEKE at commit 6f92cb7bb5e1a060c8b40913a003ed0aa63bd080, fetched from `https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/6f92cb7bb5e1a060c8b40913a003ed0aa63bd080/<dir>/KAT/<file>`, all 100 cases each, reduced by `scripts/gen_frodokem_vectors.py`, which refuses a file whose SHA-256 is not the pinned one (it regenerates the two 1344 files byte for byte). FrodoKEM (`FrodoKEM/KAT/`): `PQCkemKAT_19888_shake.rsp` (640-SHAKE, SHA-256 `712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d`), `PQCkemKAT_19888.rsp` (640-AES, `ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4`), `PQCkemKAT_31296_shake.rsp` (976-SHAKE, `e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0`), `PQCkemKAT_31296.rsp` (976-AES, `d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd`), `PQCkemKAT_43088_shake.rsp` (1344-SHAKE, `05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd`), `PQCkemKAT_43088.rsp` (1344-AES, `1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34`). eFrodoKEM (`eFrodoKEM/KAT/`, the same file names, and title lines that read "FrodoKEM-..." without the "e"): `PQCkemKAT_19888_shake.rsp` (`604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa`), `PQCkemKAT_19888.rsp` (`d1e69503e9042f9484b6e01a466865baa607471c63d7e45d2409f639ba161206`), `PQCkemKAT_31296_shake.rsp` (`32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c`), `PQCkemKAT_31296.rsp` (`32ed6b1622c845b487c3170ce6878df7baae07e90bd2819a19e5960ce04a55f7`), `PQCkemKAT_43088_shake.rsp` (`591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96`), `PQCkemKAT_43088.rsp` (`9756f7c8cc88d7048ff6e81fa66425bb1392e35c1d30016c190dba17de15221a`). The 8 to 17 MB originals are not bundled; `crates/ic-frodokem/tests/kat.rs`'s ignored `full_kat_files` reads them from `IC_FRODOKEM_KAT_DIR` (each with `FrodoKEM_KAT_` or `eFrodoKEM_KAT_` in front) and compares every byte. **Bundled** |
| `mlkem1024-frodokem1344-ecdh-p384.json` | `mlkem_case`, `mlkem_ek_sha256`, `mlkem_ct_sha256`, `ss_mlkem`, `frodo_count`, `frodo_pk_sha256`, `frodo_ct_sha256`, `ss_frodo`, `p384_case`, `p384_comment`, `p384_ephemeral`, `ek_p384`, `ct_p384`, `z`, `key`; and `selftest.key` | Not published by anyone: an independent transcription of the SP 800-227 / SP 800-56C combiner by `scripts/gen_hybrid_kem_vectors.py`, over ACVP's ML-KEM-1024 cases (`ml-kem-1024-encap.json`), the FrodoKEM designers' `PQCkemKAT_43088_shake.rsp` (pinned by SHA-256, not bundled) and Wycheproof's P-384 cases (`wycheproof-ecdh.json`). See docs/FIPS.md. **Bundled** |
| `ml-dsa-65-keygen.json` | `seed`, `pk`, `sk` | ACVP `ML-DSA-keyGen-FIPS204`, `AFT` groups, `ML-DSA-65` only. **Bundled** |
| `openssl-ml-kem.json`, `openssl-ml-dsa.json` | `seed` and keys; `c`, `k` (ML-KEM); `message`, `context`, `signature_deterministic`, `signature_hedged` (ML-DSA) | Produced by OpenSSL 3.5.7 for this repository, one ML-KEM case and two ML-DSA cases per parameter set; the commands are in each file's `source`. An independent implementation, not NIST vectors: they test interoperation, where the ACVP files test correctness. **Bundled** |
| `openssl-x509.json` | per algorithm: `ca_seed`, `leaf_seed`, serials, validity, `ca_ski`, `leaf_ski`, and OpenSSL's `ca_der` and `leaf_der` | A CA and a leaf issued by OpenSSL 3.5.7 for Ed25519, ML-DSA-65 and ML-DSA-87, with the commands in `source`. Deterministic signatures make each certificate a function of its inputs, so `ic_pkix::cert` must reproduce them exactly. **Bundled** |
| `ml-dsa-44-*.json`, `ml-dsa-87-*.json` | as for 65 | the same two files, `ML-DSA-44` and `ML-DSA-87` groups: key generation, and signatures from the external pure groups. **Bundled** |
| `slh-dsa-keygen.json`, `slh-dsa-siggen.json`, `slh-dsa-sigver.json` | `parameter_set`, then seeds and keys; `sk`, `message`, `context`, `additional_randomness`, `signature_sha256`; `pk`, `message`, `context`, `signature`, `valid` | ACVP `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`, `SLH-DSA-sigVer-FIPS205`, converted by `scripts/gen_slh_dsa_vectors.py`. **Bundled** as a subset the script describes; `--full` writes every case to a directory of your choosing, and `IC_SLH_DSA_FULL=<dir>` makes the test run them |
| `ml-dsa-mu.json` | `parameter_set`, `kind`, `source`, `pk`, `mu` or `message`, `sk`, `rnd`, `signature`, `valid` | ACVP `ML-DSA-sigGen-FIPS204` and `ML-DSA-sigVer-FIPS204` internal-interface groups, all three sets, external mu and M', converted by `scripts/gen_mldsa_mu_vectors.py`. **Bundled** |
| `ml-dsa-65-siggen.json` | `sk`, `message`, `context`, `rnd`, `signature` | ACVP `ML-DSA-sigGen-FIPS204`. Use the deterministic groups, or supply `rnd` for hedged ones. **Bundled**: both |
| `mldsa-ntt-reference.json` | `w`, `ntt_w`, `intt_w`, `a`, `b`, `mul_ntt_ab`, each 256 integers in `[0, q)`, not hex | Not an external vector: FIPS 204 `NTT`, `NTT^-1` and `MultiplyNTT` from this library's portable transform, for IronProof's Lean proof. Written by the ignored test `generate_reference_file` in `crates/ic-mldsa/src/ironproof.rs`; `the_committed_reference_matches_the_code` regenerates every case and compares. **Bundled** |
| `mlkem-ntt-reference.json` | `w`, `ntt_w`, `intt_w`, `a`, `b`, `mul_ntt_ab`, each 256 integers in `[0, q)`, not hex | Not an external vector: FIPS 203 `NTT`, `NTT^-1` and `MultiplyNTTs` from this library's portable transform, for IronProof's Lean proof. Written by the ignored test `generate_reference_file` in `crates/ic-mlkem/src/ironproof.rs`; `the_committed_reference_matches_the_code` regenerates every case and compares. **Bundled** |
| `cose-sign1.json` | `kind`, `alg`, `spki`, `payload`, `detached`, `external_aad`, `x5chain` (comma-separated DER), `tbs`, `cose`; for `deterministic` also `seed`, `kid`, `protected_extra`, `unprotected_extra` (CBOR maps) | Not a published vector: COSE_Sign1 messages from `scripts/gen_cose_vectors.py`, whose CBOR and COSE are written from RFC 8949, 9052, 9053, 8230, 9360 and 9864 independently of the Rust and signed by pyca `cryptography` 50.0.0. ES256, ES384, ES512, PS256, PS384 and PS512 on fresh keys (randomized: verified, and the ToBeSigned compared), and three Ed25519 cases under EdDSA and Ed25519 (deterministic: rebuilt byte for byte). Keys and certificates are discarded test material. **Bundled** |
| `rfc3161-tst.json` | `kind` (`token`, `eku`, `c2pa`); for tokens `name`, `made_by`, `signer_digest`, `ess_cert_id`, `data`, `token`, `tsa_cert`, `cert_included`, `expect`, `tsa_seed`, and OpenSSL's reading of the TSTInfo: `version`, `policy`, `policy_der`, `imprint_hash`, `imprint`, `serial`, `gen_time`, `accuracy`, `accuracy_seconds`, `accuracy_millis`, `accuracy_micros`, `ordering`, `nonce`, `tsa_name`; for `eku` `cert`, `time_stamping_only`; for `c2pa` also `cose`, `cose_spki`, `cose_payload`, `cose_detached`, `cose_external_aad`, `to_be_signed` | Not a published vector: RFC 3161 publishes no token. RFC 3161 time-stamp tokens from `scripts/gen_tst_vectors.py`: `openssl ts -reply` (OpenSSL 3.5.9) under a throwaway CA and TSAs -- ECDSA P-256, P-384, P-521, RSA PKCS#1 v1.5 with and without the certificate, one with only an ESSCertID -- and `openssl cms -sign -cades` over an `openssl ts` TSTInfo for RSASSA-PSS and Ed25519, each verified by OpenSSL first; five certificates for the extended-key-usage helper; and a C2PA v2 `sigTst2` time-stamp over the ES256 message of `cose-sign1.json`. The Ed25519 TSA's seed is published so tests can re-sign altered tokens. Test keys that protect nothing. **Bundled** |

## Published files kept as served

`sources/` holds files exactly as their publisher served them, line ends
included (`.gitattributes` marks the directory `-text`), so each can be
checked against the hash `docs/FIPS.md` gives for its archive.
`sources/SHA256SUMS` lists every file's own SHA-256, and
`crates/ironcrypto/tests/cavp.rs` checks that list first. The NIST CAVP
response files there -- AES ECB and CBC (KAT, MMT, MCT), GCM, CCM, CMAC and
RSA signature verification -- are read directly by that test through
`ic_vectors::parse_rsp`; the XTS files are converted by
`scripts/gen_aead_modes_vectors.py` instead. These are bundled, so a missing
one fails the run rather than skipping.

## Converting ACVP files

ACVP's own JSON nests differently for each algorithm and carries a good deal
that is irrelevant here, so the harness does not read it directly — a converter
that tracked every ACVP revision would be more code than the tests it feeds.
A few lines of `jq` do the job instead. For ML-KEM key generation:

```sh
jq '{
  algorithm: "ml-kem-768",
  source: "ACVP ML-KEM-keyGen-FIPS203",
  cases: [ .testGroups[] | select(.parameterSet == "ML-KEM-768")
           | .tests[] | {d, z, ek, dk} ]
}' ACVP-keyGen.json > testvectors/ml-kem-768-keygen.json
```

The `AFT` groups are the ones with expected outputs. If your file is a prompt
file without them, you need the matching `expectedResults` file and should join
the two on `tcId` first.

## Adding a new algorithm

Write the test beside the implementation, load with
`ic_vectors::VectorFile::load_or_report("name")`, and return early when it gives
`None`. The skip notice it prints is deliberate: a vector test that silently
passes with no input reports success for work nobody did.
