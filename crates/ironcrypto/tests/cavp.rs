//! AES (ECB and CBC), AES-GCM, AES-CCM, AES-CMAC, RSA signature
//! verification and the SP 800-135 SSH and X9.63 KDFs against NIST's CAVP
//! response files.
//!
//! The files are NIST's, unchanged, under `testvectors/sources/`:
//!
//! - `nist-cavp-aes/`: the ECB and CBC files of `KAT_AES.zip` (GFSbox,
//!   KeySbox, VarKey, VarTxt), `aesmmt.zip` and `aesmct.zip`;
//! - `nist-cavp-gcm/`: `gcmtestvectors.zip`, `gcmEncryptExtIV*` and
//!   `gcmDecrypt*`;
//! - `nist-cavp-ccm/`: `ccmtestvectors.zip`, the DVPT, VADT, VNT, VPT and VTT
//!   response files;
//! - `nist-cavp-cmac/`: `cmactestvectors.zip`, the AES generate and verify
//!   files;
//! - `nist-cavp-rsa/`: `186-3rsatestvectors.zip`, `SigVer15_186-3.rsp` and
//!   `SigVerPSS_186-3.rsp`;
//! - `nist-cavp-kdf135/`: the SP 800-135 component tests,
//!   `800-135testvectors/ssh.zip`'s `ssh.rsp` and `ansx963_2001.zip`'s
//!   `ansx963_2001.rsp`.
//!
//! Each archive came from
//! `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/`
//! (`aes/`, `mac/`, `dss/` and `components/`); `docs/FIPS.md` gives each archive's SHA-256,
//! and `testvectors/sources/SHA256SUMS` each file's, which the first test
//! here checks, so a line-end conversion on checkout cannot pass unnoticed.
//!
//! Every record in each file is read. A record this library cannot take --
//! a GCM tag shorter than 128 bits on decryption, a 1024-bit RSA modulus, a
//! SHA-1 signature -- is counted under its reason, and each test asserts the
//! counts, so neither a skip nor a silent pass can grow unnoticed. Where the
//! library refuses a record by a rule of its own, the refusal is what is
//! checked.
//!
//! CAVP publishes no CTR files: AESAVS tests CTR through the ECB core, which
//! the ECB files here cover, and `ctr_xor` is held to SP 800-38A F.5.

use std::collections::BTreeMap;

use ic_core::traits::{Aead, BlockCipher, Digest, Mac};
use ic_core::ErrorKind;
use ic_vectors::{hex, hex_field, parse_rsp, read_source, RspItem};
use ironcrypto::cipher::{self, cbc_decrypt, cbc_encrypt};
use ironcrypto::mac::{CmacAes128, CmacAes192, CmacAes256};
use ironcrypto::rsa::{
    Pkcs1Sha256, Pkcs1Sha384, Pkcs1Sha512, PssSha256, PssSha384, PssSha512, RsaPublicKey,
};

type Record = BTreeMap<String, String>;
type Tally = BTreeMap<String, usize>;

fn count(t: &mut Tally, key: impl Into<String>) {
    *t.entry(key.into()).or_insert(0) += 1;
}

/// A bundled CAVP file, as text. They are in the repository, so absence is a
/// failure, not a skip.
fn source(path: &str) -> String {
    let bytes = read_source(path)
        .unwrap_or_else(|| panic!("testvectors/sources/{path} is bundled and must be present"));
    String::from_utf8(bytes).expect("CAVP files are ASCII")
}

/// Each item in file order, with the headers in force and the shared values
/// of earlier non-case records (CCM's `Key`, RSA's `n`) merged under the
/// record's own fields. A record is a case if it has `key`.
fn cases(path: &str, key: &str) -> Vec<(Record, Record)> {
    let mut headers = Record::new();
    let mut shared = Record::new();
    let mut out = Vec::new();
    for item in parse_rsp(&source(path)) {
        match item {
            RspItem::Header(k, v) => {
                // A direction header replaces the other.
                if k == "ENCRYPT" || k == "DECRYPT" {
                    headers.remove("ENCRYPT");
                    headers.remove("DECRYPT");
                }
                headers.insert(k, v);
            }
            RspItem::Record(r) if r.contains_key(key) => {
                let mut merged = shared.clone();
                merged.extend(r);
                out.push((headers.clone(), merged));
            }
            RspItem::Record(r) => shared.extend(r),
        }
    }
    out
}

fn number(r: &Record, name: &str) -> usize {
    r.get(name)
        .unwrap_or_else(|| panic!("no {name}"))
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("{name} is not a number"))
}

/// A hex field cut to the byte length NIST states. CAVP writes an empty
/// value as `00`, with the length beside it saying zero.
fn sized(r: &Record, name: &str, len: usize) -> Vec<u8> {
    let mut v = hex_field(r, name);
    assert!(v.len() >= len, "{name} shorter than its stated length");
    v.truncate(len);
    v
}

#[test]
fn every_bundled_source_file_has_its_recorded_sha256() {
    let sums = source("SHA256SUMS");
    let mut n = 0;
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let (want, path) = line.split_once("  ").expect("sha256sum format");
        let bytes = read_source(path).unwrap_or_else(|| panic!("{path} listed but absent"));
        let got = ironcrypto::hash::Sha256::digest(&bytes).unwrap();
        assert_eq!(hex(got.as_ref()), want, "{path}");
        n += 1;
    }
    // 36 AES, 6 GCM, 15 CCM, 6 CMAC, 2 RSA, the two XTS files, the nine
    // Wycheproof ML-DSA files, the SP 800-135 SSH and X9.63 KDF files, the
    // twelve SP 800-38F KW and KWP files, and the three Wycheproof RSA files
    // for 8192 bits and the sizes between the standard ones.
    assert_eq!(n, 36 + 6 + 15 + 6 + 2 + 2 + 9 + 2 + 12 + 3);
}

// --- AES: ECB and CBC --------------------------------------------------------

/// The block cipher for each key length, behind one enum so the MCT loops
/// below are written once.
enum Aes {
    A128(cipher::Aes128),
    A192(cipher::Aes192),
    A256(cipher::Aes256),
}

impl Aes {
    fn new(key: &[u8]) -> Aes {
        match key.len() {
            16 => Aes::A128(cipher::Aes128::new(key).unwrap()),
            24 => Aes::A192(cipher::Aes192::new(key).unwrap()),
            32 => Aes::A256(cipher::Aes256::new(key).unwrap()),
            n => panic!("AES key of {n} bytes"),
        }
    }
    /// ECB over whole blocks, through `encrypt_blocks`, which the AES-NI
    /// backend pipelines, rather than one block at a time.
    fn ecb(&self, encrypt: bool, data: &mut [u8]) {
        match (self, encrypt) {
            (Aes::A128(c), true) => c.encrypt_blocks(data).unwrap(),
            (Aes::A192(c), true) => c.encrypt_blocks(data).unwrap(),
            (Aes::A256(c), true) => c.encrypt_blocks(data).unwrap(),
            (Aes::A128(c), false) => data
                .chunks_mut(16)
                .for_each(|b| c.decrypt_block(b).unwrap()),
            (Aes::A192(c), false) => data
                .chunks_mut(16)
                .for_each(|b| c.decrypt_block(b).unwrap()),
            (Aes::A256(c), false) => data
                .chunks_mut(16)
                .for_each(|b| c.decrypt_block(b).unwrap()),
        }
    }
    fn cbc(&self, encrypt: bool, iv: &[u8], data: &mut [u8]) {
        match (self, encrypt) {
            (Aes::A128(c), true) => cbc_encrypt(c, iv, data).unwrap(),
            (Aes::A192(c), true) => cbc_encrypt(c, iv, data).unwrap(),
            (Aes::A256(c), true) => cbc_encrypt(c, iv, data).unwrap(),
            (Aes::A128(c), false) => cbc_decrypt(c, iv, data).unwrap(),
            (Aes::A192(c), false) => cbc_decrypt(c, iv, data).unwrap(),
            (Aes::A256(c), false) => cbc_decrypt(c, iv, data).unwrap(),
        }
    }
}

const AES_KAT: [&str; 4] = ["GFSbox", "KeySbox", "VarKey", "VarTxt"];

/// The known-answer and multi-block files: each record in its own direction.
#[test]
fn aes_ecb_and_cbc_known_answer_and_multi_block_files() {
    let mut tally = Tally::new();
    for mode in ["ECB", "CBC"] {
        for bits in [128, 192, 256] {
            let mut files: Vec<String> =
                AES_KAT.iter().map(|k| format!("{mode}{k}{bits}")).collect();
            files.push(format!("{mode}MMT{bits}"));
            for file in files {
                let path = format!("nist-cavp-aes/{file}.rsp");
                for (h, r) in cases(&path, "COUNT") {
                    let encrypt = h.contains_key("ENCRYPT");
                    let key = hex_field(&r, "KEY");
                    assert_eq!(key.len() * 8, bits, "{path}");
                    let (pt, ct) = (hex_field(&r, "PLAINTEXT"), hex_field(&r, "CIPHERTEXT"));
                    let (input, want) = if encrypt { (&pt, &ct) } else { (&ct, &pt) };
                    let mut buf = input.clone();
                    let aes = Aes::new(&key);
                    if mode == "ECB" {
                        aes.ecb(encrypt, &mut buf);
                    } else {
                        aes.cbc(encrypt, &hex_field(&r, "IV"), &mut buf);
                    }
                    assert_eq!(hex(&buf), hex(want), "{path} COUNT {}", r["COUNT"]);
                    count(
                        &mut tally,
                        format!("{mode} {}", if encrypt { "encrypt" } else { "decrypt" }),
                    );
                }
            }
        }
    }
    println!("{tally:#?}");
    // Per key length: KAT 2*(GFSbox + KeySbox + VarKey + VarTxt) and MMT 2*10.
    // GFSbox 7/6/5, KeySbox 21/24/16, VarKey 128/192/256, VarTxt 128 each.
    let per_direction =
        (7 + 21 + 128 + 128 + 10) + (6 + 24 + 192 + 128 + 10) + (5 + 16 + 256 + 128 + 10);
    for k in ["ECB encrypt", "ECB decrypt", "CBC encrypt", "CBC decrypt"] {
        assert_eq!(tally[k], per_direction, "{k}");
    }
}

/// The new key of AESAVS's Monte Carlo test: the old one XORed with the
/// last key-length bits of the last two outputs.
fn mct_next_key(key: &mut [u8], prev: &[u8; 16], last: &[u8; 16]) {
    let mut tail = prev.to_vec();
    tail.extend_from_slice(last);
    let tail = &tail[32 - key.len()..];
    key.iter_mut().zip(tail).for_each(|(k, t)| *k ^= t);
}

/// The Monte Carlo files, run as AESAVS section 6.4 prescribes: each
/// record's output is the 1000th block of a chain whose every step feeds the
/// next, and the record's key, input and IV are the ones the previous
/// record's chain left. The chain runs from the first record alone, so every
/// later record checks the arithmetic of all those before it.
#[test]
fn aes_ecb_and_cbc_monte_carlo() {
    let mut checked = 0;
    for mode in ["ECB", "CBC"] {
        for bits in [128, 192, 256] {
            let path = format!("nist-cavp-aes/{mode}MCT{bits}.rsp");
            let all = cases(&path, "COUNT");
            for encrypt in [true, false] {
                let dir: Vec<&Record> = all
                    .iter()
                    .filter(|(h, _)| h.contains_key("ENCRYPT") == encrypt)
                    .map(|(_, r)| r)
                    .collect();
                assert_eq!(dir.len(), 100, "{path}");
                let (in_name, out_name) = if encrypt {
                    ("PLAINTEXT", "CIPHERTEXT")
                } else {
                    ("CIPHERTEXT", "PLAINTEXT")
                };
                let block =
                    |r: &Record, name: &str| -> [u8; 16] { hex_field(r, name).try_into().unwrap() };
                let mut key = hex_field(dir[0], "KEY");
                let mut input = block(dir[0], in_name);
                let mut iv = if mode == "CBC" {
                    block(dir[0], "IV")
                } else {
                    [0; 16]
                };
                for r in &dir {
                    let at = format!(
                        "{path} {} COUNT {}",
                        if encrypt { "encrypt" } else { "decrypt" },
                        r["COUNT"]
                    );
                    assert_eq!(hex(&key), r["KEY"].to_lowercase(), "{at}");
                    assert_eq!(hex(&input), r[in_name].to_lowercase(), "{at}");
                    let aes = Aes::new(&key);
                    // out[j] for the last two j, which the next key needs.
                    let (mut prev, mut out) = ([0u8; 16], [0u8; 16]);
                    if mode == "ECB" {
                        let mut x = input;
                        for _ in 0..1000 {
                            aes.ecb(encrypt, &mut x);
                            prev = out;
                            out = x;
                        }
                        input = out;
                    } else {
                        assert_eq!(hex(&iv), r["IV"].to_lowercase(), "{at}");
                        // One CBC chain across the 1000 blocks, a block per
                        // call: block j is chained to the ciphertext before
                        // it (the IV for j = 0). Its input is the IV for
                        // j = 1, and the output two steps back after that.
                        let (mut x, mut chain) = (input, iv);
                        let mut outs: Vec<[u8; 16]> = Vec::with_capacity(1000);
                        for j in 0..1000 {
                            let mut b = x;
                            aes.cbc(encrypt, &chain, &mut b);
                            chain = if encrypt { b } else { x };
                            outs.push(b);
                            x = if j == 0 { iv } else { outs[j - 1] };
                        }
                        prev = outs[998];
                        out = outs[999];
                        iv = out;
                        input = prev;
                    }
                    assert_eq!(hex(&out), r[out_name].to_lowercase(), "{at}");
                    mct_next_key(&mut key, &prev, &out);
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 2 * 3 * 2 * 100);
}

// --- AES-GCM -----------------------------------------------------------------

/// Seal or open with whichever AES-GCM type the key length names.
fn gcm<F, T>(key: &[u8], f: F) -> T
where
    F: FnOnce(&dyn GcmLike) -> T,
{
    match key.len() {
        16 => f(&cipher::Aes128Gcm::new(key).unwrap()),
        24 => f(&cipher::Aes192Gcm::new(key).unwrap()),
        32 => f(&cipher::Aes256Gcm::new(key).unwrap()),
        n => panic!("AES key of {n} bytes"),
    }
}

/// `Aead`'s two calls, object-safe, so each AEAD test is written once over
/// every key length.
trait GcmLike {
    fn seal(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> ic_core::Result<()>;
    fn open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> ic_core::Result<()>;
}

impl<A: Aead> GcmLike for A {
    fn seal(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> ic_core::Result<()> {
        self.seal_detached(nonce, aad, data, tag)
    }
    fn open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> ic_core::Result<()> {
        self.open_detached(nonce, aad, data, tag)
    }
}

/// Encryption: every record. SP 800-38D defines a `t`-bit tag as the first
/// `t` bits of the full one, so a shorter tag is checked as the prefix of the
/// 128-bit tag this library makes. IVs of 8, 96 and 1024 bits are all here;
/// the two that are not 96 bits go through GHASH to make the first counter.
#[test]
fn aes_gcm_encryption_matches_cavp() {
    let mut tally = Tally::new();
    for bits in [128, 192, 256] {
        let path = format!("nist-cavp-gcm/gcmEncryptExtIV{bits}.rsp");
        for (h, r) in cases(&path, "Count") {
            let at = format!("{path} {h:?} Count {}", r["Count"]);
            let key = hex_field(&r, "Key");
            assert_eq!(key.len() * 8, bits);
            let (iv, pt, aad) = (
                hex_field(&r, "IV"),
                hex_field(&r, "PT"),
                hex_field(&r, "AAD"),
            );
            let (ct, tag) = (hex_field(&r, "CT"), hex_field(&r, "Tag"));
            assert_eq!(iv.len() * 8, number(&h, "IVlen"), "{at}");
            assert_eq!(tag.len() * 8, number(&h, "Taglen"), "{at}");
            let mut buf = pt.clone();
            let mut full = [0u8; 16];
            gcm(&key, |c| c.seal(&iv, &aad, &mut buf, &mut full)).unwrap();
            assert_eq!(hex(&buf), hex(&ct), "{at}");
            assert_eq!(hex(&full[..tag.len()]), hex(&tag), "{at}");
            count(&mut tally, format!("IV {} bits", iv.len() * 8));
        }
    }
    println!("{tally:#?}");
    // 525 groups of 15 per key length: 7 tag lengths x 5 PT x 5 AAD x 3 IVs.
    for iv in ["IV 8 bits", "IV 96 bits", "IV 1024 bits"] {
        assert_eq!(tally[iv], 3 * 175 * 15, "{iv}");
    }
}

/// Decryption: a 128-bit tag is opened, and must give the plaintext or, for a
/// record NIST marks `FAIL`, be refused with the buffer cleared. This library
/// takes only 128-bit tags (`Aes*Gcm` refuses a shorter one, which is checked
/// too), so for a shorter tag the passing records are checked by sealing
/// their plaintext, and a `FAIL` with a short tag is counted and not judged.
#[test]
fn aes_gcm_decryption_matches_cavp() {
    let mut tally = Tally::new();
    for bits in [128, 192, 256] {
        let path = format!("nist-cavp-gcm/gcmDecrypt{bits}.rsp");
        for (h, r) in cases(&path, "Count") {
            let at = format!("{path} {h:?} Count {}", r["Count"]);
            let key = hex_field(&r, "Key");
            let (iv, ct, aad, tag) = (
                hex_field(&r, "IV"),
                hex_field(&r, "CT"),
                hex_field(&r, "AAD"),
                hex_field(&r, "Tag"),
            );
            let fail = r.contains_key("FAIL");
            assert_eq!(fail, !r.contains_key("PT"), "{at}");
            let mut buf = ct.clone();
            let opened = gcm(&key, |c| c.open(&iv, &aad, &mut buf, &tag));
            if tag.len() == 16 {
                if fail {
                    let e = opened.expect_err(&at);
                    assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{at}");
                    assert!(buf.iter().all(|b| *b == 0), "{at}: plaintext left");
                    count(&mut tally, "128-bit tag: FAIL refused");
                } else {
                    opened.unwrap_or_else(|e| panic!("{at}: {e:?}"));
                    assert_eq!(hex(&buf), hex(&hex_field(&r, "PT")), "{at}");
                    count(&mut tally, "128-bit tag: opened");
                }
                continue;
            }
            assert_eq!(
                opened.expect_err(&at).kind(),
                ErrorKind::InvalidLength,
                "{at}"
            );
            if fail {
                count(&mut tally, "short tag: FAIL not judged");
                continue;
            }
            let mut sealed = hex_field(&r, "PT");
            let mut full = [0u8; 16];
            gcm(&key, |c| c.seal(&iv, &aad, &mut sealed, &mut full)).unwrap();
            assert_eq!(hex(&sealed), hex(&ct), "{at}");
            assert_eq!(hex(&full[..tag.len()]), hex(&tag), "{at}");
            count(&mut tally, "short tag: sealed to match");
        }
    }
    println!("{tally:#?}");
    let total: usize = tally.values().sum();
    assert_eq!(total, 3 * 525 * 15);
    assert_eq!(
        tally["128-bit tag: opened"] + tally["128-bit tag: FAIL refused"],
        3 * 75 * 15
    );
    // Counted from the files.
    assert_eq!(tally["128-bit tag: opened"], 1651);
    assert_eq!(tally["128-bit tag: FAIL refused"], 1724);
    assert_eq!(tally["short tag: sealed to match"], 10066);
    assert_eq!(tally["short tag: FAIL not judged"], 10184);
}

// --- AES-CCM -----------------------------------------------------------------

/// CCM under each AES key length.
fn ccm<T>(key: &[u8], f: impl FnOnce(&dyn GcmLike) -> T) -> T {
    match key.len() {
        16 => f(&cipher::Aes128Ccm::new(key).unwrap()),
        24 => f(&cipher::Aes192Ccm::new(key).unwrap()),
        32 => f(&cipher::Aes256Ccm::new(key).unwrap()),
        n => panic!("a {n}-byte AES key"),
    }
}

/// Every CCM file: the generation-encryption tests (VADT, VNT, VPT, VTT:
/// each record sealed to NIST's ciphertext and tag, and opened back) and
/// decryption-verification (DVPT: `Pass` opens to the payload, `Fail` is
/// refused with the buffer cleared).
#[test]
fn aes_ccm_matches_cavp() {
    let mut tally = Tally::new();
    for test in ["VADT", "VNT", "VPT", "VTT", "DVPT"] {
        for bits in [128, 192, 256] {
            let path = format!("nist-cavp-ccm/{test}{bits}.rsp");
            for (h, r) in cases(&path, "Count") {
                // The lengths are a header in some files and a leading record
                // in others.
                let len = |name: &str| {
                    r.get(name)
                        .or(h.get(name))
                        .unwrap()
                        .trim()
                        .parse::<usize>()
                        .unwrap()
                };
                let (alen, plen, nlen, tlen) = (len("Alen"), len("Plen"), len("Nlen"), len("Tlen"));
                let at = format!("{path} {h:?} Count {}", r["Count"]);
                let key = hex_field(&r, "Key");
                assert_eq!(key.len() * 8, bits);
                let nonce = hex_field(&r, "Nonce");
                assert_eq!(nonce.len(), nlen, "{at}");
                let aad = sized(&r, "Adata", alen);
                let out = hex_field(&r, "CT");
                assert_eq!(out.len(), plen + tlen, "{at}");
                let (ct, tag) = out.split_at(plen);
                let pass = r.get("Result").is_none_or(|v| v.starts_with("Pass"));
                let mut opened = ct.to_vec();
                let mut sealed = if pass {
                    sized(&r, "Payload", plen)
                } else {
                    Vec::new()
                };
                let mut made = vec![0u8; tlen];
                let (seal, open) = ccm(&key, |c| {
                    let seal = if pass {
                        Some(c.seal(&nonce, &aad, &mut sealed, &mut made))
                    } else {
                        None
                    };
                    (seal, c.open(&nonce, &aad, &mut opened, tag))
                });
                if pass {
                    seal.unwrap().unwrap_or_else(|e| panic!("{at}: {e:?}"));
                    assert_eq!(hex(&sealed), hex(ct), "{at}");
                    assert_eq!(hex(&made), hex(tag), "{at}");
                    open.unwrap_or_else(|e| panic!("{at}: {e:?}"));
                    assert_eq!(hex(&opened), hex(&sized(&r, "Payload", plen)), "{at}");
                    count(&mut tally, format!("{test}: matched"));
                } else {
                    assert_eq!(
                        open.expect_err(&at).kind(),
                        ErrorKind::AuthenticationFailed,
                        "{at}"
                    );
                    assert!(opened.iter().all(|b| *b == 0), "{at}: plaintext left");
                    count(&mut tally, format!("{test}: Fail refused"));
                }
            }
        }
    }
    println!("{tally:#?}");
    // Per key length: VADT 330, VNT 70, VPT 250, VTT 70 records, and DVPT
    // 240 (80 Pass), counted from the files.
    for (test, n) in [
        ("VADT", 330),
        ("VNT", 70),
        ("VPT", 250),
        ("VTT", 70),
        ("DVPT", 80),
    ] {
        assert_eq!(tally[&format!("{test}: matched")], 3 * n, "{test}");
    }
    assert_eq!(tally["DVPT: Fail refused"], 3 * 160);
}

// --- AES-CMAC ----------------------------------------------------------------

fn cmac(key: &[u8], msg: &[u8]) -> [u8; 16] {
    match key.len() {
        16 => CmacAes128::mac(key, msg).unwrap(),
        24 => CmacAes192::mac(key, msg).unwrap(),
        32 => CmacAes256::mac(key, msg).unwrap(),
        n => panic!("AES key of {n} bytes"),
    }
}

fn cmac_verify(key: &[u8], msg: &[u8], tag: &[u8]) -> ic_core::Result<()> {
    match key.len() {
        16 => CmacAes128::verify(key, msg, tag),
        24 => CmacAes192::verify(key, msg, tag),
        _ => CmacAes256::verify(key, msg, tag),
    }
}

/// Generation: the tag of each record, truncated to its `Tlen` as SP 800-38B
/// section 6.2 defines (the leftmost bits). Verification: `P` records match
/// and `F` records (message, MAC or key changed) do not. Full-length tags go
/// through `Mac::verify` as well, which must agree.
#[test]
fn aes_cmac_matches_cavp() {
    let mut tally = Tally::new();
    for kind in ["Gen", "Ver"] {
        for bits in [128, 192, 256] {
            let path = format!("nist-cavp-cmac/CMAC{kind}AES{bits}.rsp");
            for (_, r) in cases(&path, "Count") {
                let at = format!("{path} Count {}", r["Count"]);
                let key = hex_field(&r, "Key");
                assert_eq!(key.len(), number(&r, "Klen"), "{at}");
                let msg = sized(&r, "Msg", number(&r, "Mlen"));
                let want = hex_field(&r, "Mac");
                assert_eq!(want.len(), number(&r, "Tlen"), "{at}");
                let tag = cmac(&key, &msg);
                let matches = tag[..want.len()] == want[..];
                let pass = r.get("Result").is_none_or(|v| v.starts_with('P'));
                assert_eq!(matches, pass, "{at}");
                if want.len() == 16 {
                    assert_eq!(cmac_verify(&key, &msg, &want).is_ok(), pass, "{at}");
                    count(&mut tally, "full tag through verify");
                }
                count(
                    &mut tally,
                    format!("{kind} {}", if pass { "P" } else { "F" }),
                );
            }
        }
    }
    println!("{tally:#?}");
    // Counted from the files: 96, 144 and 96 generation records; 240, 360
    // and 240 verification records, a fifth of them P.
    assert_eq!(tally["Gen P"], 96 + 144 + 96);
    assert_eq!(tally["Ver P"], 48 + 72 + 48);
    assert_eq!(tally["Ver F"], 192 + 288 + 192);
    assert!(tally["full tag through verify"] > 0);
}

// --- RSA signature verification ---------------------------------------------

/// The public exponent, written in hex that NIST sometimes gives an odd
/// number of digits (`e = 9ffbd`), and sometimes pads with zeros.
fn exponent(text: &str) -> u64 {
    let digits = text.trim().trim_start_matches('0');
    assert!(digits.len() <= 16, "exponent too wide");
    u64::from_str_radix(digits, 16).expect("hex exponent")
}

/// Hex written as an integer, padded on the left to `len` bytes.
fn fixed(text: &str, len: usize) -> Vec<u8> {
    let digits = text.trim();
    assert!(digits.len() <= 2 * len, "longer than {len} bytes");
    let padded = format!("{}{digits}", "0".repeat(2 * len - digits.len()));
    let mut out = vec![0u8; len];
    ic_core::codec::hex_decode(padded.as_bytes(), &mut out).expect("hex");
    out
}

/// PKCS#1 v1.5 and PSS verification against `SigVer15_186-3.rsp` and
/// `SigVerPSS_186-3.rsp`. Each `P` record under SHA-256, -384 or -512 and a
/// 2048- or 3072-bit modulus must verify and each `F` must not.
///
/// What is refused by rule is checked as refused: a 1024-bit modulus is
/// refused when the key is built (SP 800-131A); SHA-1 and SHA-224 signatures
/// have no verifier here and are counted. This library's PSS takes a salt as
/// long as the hash, so a `P` record with any other salt -- the 3072-bit
/// groups, where NIST chose 0 or 24 bytes -- is a valid signature of a PSS
/// this library does not have, and must be refused.
#[test]
fn rsa_signature_verification_matches_cavp() {
    let mut tally = Tally::new();
    for (scheme, file) in [("pkcs1", "SigVer15_186-3"), ("pss", "SigVerPSS_186-3")] {
        let path = format!("nist-cavp-rsa/{file}.rsp");
        for (h, r) in cases(&path, "Result") {
            let at = format!("{path} {h:?} {}", &r["Msg"][..16]);
            let n = hex_field(&r, "n");
            let e = exponent(&r["e"]);
            let pass = r["Result"].starts_with('P');
            let key = RsaPublicKey::from_components(&n, e);
            if h["mod"] == "1024" {
                assert_eq!(
                    key.err().expect(&at).kind(),
                    ErrorKind::InvalidParameter,
                    "{at}"
                );
                count(&mut tally, format!("{scheme} 1024-bit: key refused"));
                continue;
            }
            let key = key.unwrap_or_else(|e| panic!("{at}: {e:?}"));
            // `SigVer15_186-3.rsp` writes `Msg` and `S` as integers, leading
            // zero digits dropped (255 hex digits for a 128-byte message).
            // Every message in both files is 128 bytes, and a signature is
            // as long as the modulus, so each is put back to that length.
            let (msg, sig) = (fixed(&r["Msg"], 128), fixed(&r["S"], key.size()));
            let hash = r["SHAAlg"].as_str();
            let got = match (scheme, hash) {
                ("pkcs1", "SHA256") => Pkcs1Sha256::verify(&key, &msg, &sig),
                ("pkcs1", "SHA384") => Pkcs1Sha384::verify(&key, &msg, &sig),
                ("pkcs1", "SHA512") => Pkcs1Sha512::verify(&key, &msg, &sig),
                ("pss", "SHA256") => PssSha256::verify(&key, &msg, &sig),
                ("pss", "SHA384") => PssSha384::verify(&key, &msg, &sig),
                ("pss", "SHA512") => PssSha512::verify(&key, &msg, &sig),
                (_, "SHA1" | "SHA224") => {
                    count(&mut tally, format!("{scheme} {hash}: no such verifier"));
                    continue;
                }
                other => panic!("{at}: {other:?}"),
            };
            let hash_len = match hash {
                "SHA256" => 32,
                "SHA384" => 48,
                _ => 64,
            };
            let ours = scheme == "pkcs1" || hex_field(&r, "SaltVal").len() == hash_len;
            match (pass, ours) {
                (true, true) => {
                    got.unwrap_or_else(|e| panic!("{at}: valid and refused: {e:?}"));
                    count(&mut tally, format!("{scheme} {}: P verified", h["mod"]));
                }
                (true, false) => {
                    got.expect_err(&at);
                    count(
                        &mut tally,
                        format!("{scheme} {}: P, other salt length, refused", h["mod"]),
                    );
                }
                (false, _) => {
                    got.expect_err(&at);
                    count(&mut tally, format!("{scheme} {}: F refused", h["mod"]));
                }
            }
        }
    }
    println!("{tally:#?}");
    let total: usize = tally.values().sum();
    assert_eq!(total, 270 * 2);
    for scheme in ["pkcs1", "pss"] {
        assert_eq!(tally[&format!("{scheme} 1024-bit: key refused")], 90);
        assert_eq!(tally[&format!("{scheme} SHA1: no such verifier")], 36);
        assert_eq!(tally[&format!("{scheme} SHA224: no such verifier")], 36);
        assert_eq!(tally[&format!("{scheme} 2048: P verified")], 9);
        assert_eq!(tally[&format!("{scheme} 2048: F refused")], 45);
        assert_eq!(tally[&format!("{scheme} 3072: F refused")], 45);
    }
    assert_eq!(tally["pkcs1 3072: P verified"], 9);
    // NIST's 3072-bit PSS salts are 0 and 24 bytes: none is this library's.
    assert_eq!(tally["pss 3072: P, other salt length, refused"], 9);
}

// --- SP 800-135 KDFs ----------------------------------------------------------

/// Each record of a CAVP SP 800-135 file with the hash header in force
/// (`SHA-1` .. `SHA-512`). The other headers state lengths that each record's
/// own values already carry.
fn kdf135_records(path: &str, key: &str) -> Vec<(String, Record)> {
    let mut hash = String::new();
    let mut out = Vec::new();
    for item in parse_rsp(&source(path)) {
        match item {
            RspItem::Header(k, _) if k.starts_with("SHA-") => hash = k,
            RspItem::Header(..) => {}
            RspItem::Record(r) if r.contains_key(key) => out.push((hash.clone(), r)),
            RspItem::Record(_) => {}
        }
    }
    out
}

fn kdf_hash(name: &str) -> Option<ironcrypto::kdf::Sha2> {
    use ironcrypto::kdf::Sha2;
    match name {
        "SHA-224" => Some(Sha2::Sha224),
        "SHA-256" => Some(Sha2::Sha256),
        "SHA-384" => Some(Sha2::Sha384),
        "SHA-512" => Some(Sha2::Sha512),
        _ => None,
    }
}

/// NIST CAVP `ssh.rsp` (CAVS 14.1, from `800-135testvectors/ssh.zip`): every
/// record, all six keys of each. `K` is given there as the key exchange
/// encodes it, an `mpint` with its length prefix, which is what
/// `ic_kdf::ssh::derive` takes. The SHA-1 records are counted here and run in
/// `ic_kdf::ssh`'s own tests over a test-only SHA-1, since they are the only
/// ones whose keys extend past one digest.
#[test]
fn ssh_kdf_matches_cavp() {
    use ironcrypto::kdf::ssh::{derive, Letter};
    const FIELDS: [(Letter, &str); 6] = [
        (Letter::IvClientToServer, "Initial IV (client to server)"),
        (Letter::IvServerToClient, "Initial IV (server to client)"),
        (
            Letter::KeyClientToServer,
            "Encryption key (client to server)",
        ),
        (
            Letter::KeyServerToClient,
            "Encryption key (server to client)",
        ),
        (
            Letter::MacClientToServer,
            "Integrity key (client to server)",
        ),
        (
            Letter::MacServerToClient,
            "Integrity key (server to client)",
        ),
    ];
    let mut tally = Tally::new();
    for (hash, r) in kdf135_records("nist-cavp-kdf135/ssh.rsp", "K") {
        let Some(alg) = kdf_hash(&hash) else {
            count(&mut tally, format!("{hash}: no such hash here"));
            continue;
        };
        let (k, h, sid) = (
            hex_field(&r, "K"),
            hex_field(&r, "H"),
            hex_field(&r, "session_id"),
        );
        for (letter, field) in FIELDS {
            let want = hex_field(&r, field);
            let mut got = vec![0u8; want.len()];
            derive(alg, &k, &h, letter, &sid, &mut got).unwrap();
            assert_eq!(hex(&got), hex(&want), "{hash} COUNT {} {field}", r["COUNT"]);
        }
        count(&mut tally, format!("{hash}: six keys matched"));
    }
    println!("{tally:#?}");
    // Two groups of ten records for each hash: 1024- and 2048-bit secrets.
    for hash in ["SHA-224", "SHA-256", "SHA-384", "SHA-512"] {
        assert_eq!(tally[&format!("{hash}: six keys matched")], 20, "{hash}");
    }
    assert_eq!(tally["SHA-1: no such hash here"], 20);
    assert_eq!(tally.values().sum::<usize>(), 100);
}

/// NIST CAVP `ansx963_2001.rsp` (CAVS 12.0, from
/// `800-135testvectors/ansx963_2001.zip`): every record. Each group of ten
/// derives 128 bits with no SharedInfo, or 1024 bits under a 128-bit
/// SharedInfo: five blocks under SHA-224, down to two under SHA-512. The
/// SHA-512 group with SharedInfo has a 521-bit Z, a P-521 x-coordinate. The
/// SHA-1 records are counted, as no SHA-1 is offered for key derivation.
#[test]
fn x963_kdf_matches_cavp() {
    let mut tally = Tally::new();
    for (hash, r) in kdf135_records("nist-cavp-kdf135/ansx963_2001.rsp", "Z") {
        let Some(alg) = kdf_hash(&hash) else {
            count(&mut tally, format!("{hash}: no such hash here"));
            continue;
        };
        let z = hex_field(&r, "Z");
        // An empty SharedInfo is written as nothing after the `=`.
        let info = hex_field(&r, "SharedInfo");
        let want = hex_field(&r, "key_data");
        let mut got = vec![0u8; want.len()];
        ironcrypto::kdf::x963::derive(alg, &z, &info, &mut got).unwrap();
        assert_eq!(hex(&got), hex(&want), "{hash} COUNT {}", r["COUNT"]);
        let blocks = want.len().div_ceil(alg.output_len());
        count(&mut tally, format!("{hash}: matched, {blocks} blocks"));
    }
    println!("{tally:#?}");
    for (hash, long_blocks) in [
        ("SHA-224", 5),
        ("SHA-256", 4),
        ("SHA-384", 3),
        ("SHA-512", 2),
    ] {
        assert_eq!(tally[&format!("{hash}: matched, 1 blocks")], 10, "{hash}");
        assert_eq!(
            tally[&format!("{hash}: matched, {long_blocks} blocks")],
            10,
            "{hash}"
        );
    }
    assert_eq!(tally["SHA-1: no such hash here"], 20);
    assert_eq!(tally.values().sum::<usize>(), 100);
}

// --- AES Key Wrap --------------------------------------------------------------

/// Wrap under a KEK of any AES length, chosen by its length.
type WrapFn = fn(&[u8], &[u8], &mut [u8]) -> ic_core::Result<()>;
/// Unwrap, returning the length recovered: KW's is the output's.
type UnwrapFn = fn(&[u8], &[u8], &mut [u8]) -> ic_core::Result<usize>;

fn kw_wrap(kek: &[u8], pt: &[u8], out: &mut [u8]) -> ic_core::Result<()> {
    match kek.len() {
        16 => cipher::Aes128Kw::wrap(kek, pt, out),
        24 => cipher::Aes192Kw::wrap(kek, pt, out),
        _ => cipher::Aes256Kw::wrap(kek, pt, out),
    }
}

fn kw_unwrap(kek: &[u8], ct: &[u8], out: &mut [u8]) -> ic_core::Result<usize> {
    let r = match kek.len() {
        16 => cipher::Aes128Kw::unwrap(kek, ct, out),
        24 => cipher::Aes192Kw::unwrap(kek, ct, out),
        _ => cipher::Aes256Kw::unwrap(kek, ct, out),
    };
    r.map(|()| out.len())
}

fn kwp_wrap(kek: &[u8], pt: &[u8], out: &mut [u8]) -> ic_core::Result<()> {
    match kek.len() {
        16 => cipher::Aes128Kwp::wrap(kek, pt, out),
        24 => cipher::Aes192Kwp::wrap(kek, pt, out),
        _ => cipher::Aes256Kwp::wrap(kek, pt, out),
    }
}

fn kwp_unwrap(kek: &[u8], ct: &[u8], out: &mut [u8]) -> ic_core::Result<usize> {
    match kek.len() {
        16 => cipher::Aes128Kwp::unwrap(kek, ct, out),
        24 => cipher::Aes192Kwp::unwrap(kek, ct, out),
        _ => cipher::Aes256Kwp::unwrap(kek, ct, out),
    }
}

/// NIST CAVP `kwtestvectors.zip` (SP 800-38F): the twelve KW and KWP files
/// that use the forward cipher, every record. Authenticated encryption
/// (`*_AE_*`) wraps to NIST's ciphertext and unwraps back; authenticated
/// decryption (`*_AD_*`) unwraps to NIST's plaintext or, for the 100 records
/// a file marked `FAIL`, is refused as an authentication failure with the
/// output buffer left as it was. KW lengths are
/// 128, 192, 256, 320 and 4096 bits; KWP's 8, 64, 72, 248 and 4096, the
/// first two taking RFC 5649's single-block path. The `_inv` files, which
/// wrap with the inverse cipher as SP 800-38F permits, are left out: this
/// library wraps with the forward cipher.
#[test]
fn aes_kw_and_kwp_match_cavp() {
    let mut tally = Tally::new();
    for mode in ["KW", "KWP"] {
        let (wrap, unwrap): (WrapFn, UnwrapFn) = if mode == "KW" {
            (kw_wrap, kw_unwrap)
        } else {
            (kwp_wrap, kwp_unwrap)
        };
        for bits in [128, 192, 256] {
            for (_, r) in cases(&format!("nist-cavp-kw/{mode}_AE_{bits}.txt"), "K") {
                let (k, p, c) = (hex_field(&r, "K"), hex_field(&r, "P"), hex_field(&r, "C"));
                assert_eq!(k.len() * 8, bits);
                let at = format!("{mode}_AE_{bits} COUNT {}", r["COUNT"]);
                let mut got = vec![0u8; c.len()];
                wrap(&k, &p, &mut got).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                assert_eq!(hex(&got), hex(&c), "{at}");
                let mut back = vec![0u8; c.len() - 8];
                let n = unwrap(&k, &c, &mut back).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                assert_eq!(hex(&back[..n]), hex(&p), "{at}");
                count(
                    &mut tally,
                    format!("{mode} {bits} AE: wrapped and unwrapped"),
                );
            }
            for (_, r) in cases(&format!("nist-cavp-kw/{mode}_AD_{bits}.txt"), "K") {
                let (k, c) = (hex_field(&r, "K"), hex_field(&r, "C"));
                let at = format!("{mode}_AD_{bits} COUNT {}", r["COUNT"]);
                let mut back = vec![0xa5u8; c.len().saturating_sub(8).max(8)];
                let got = unwrap(&k, &c, &mut back);
                if r.contains_key("FAIL") {
                    let err = got.expect_err(&at);
                    assert_eq!(err.kind(), ErrorKind::AuthenticationFailed, "{at}");
                    assert!(
                        back.iter().all(|&b| b == 0xa5),
                        "{at}: a refused unwrap wrote"
                    );
                    count(&mut tally, format!("{mode} {bits} AD: FAIL refused"));
                } else {
                    let n = got.unwrap_or_else(|e| panic!("{at}: {e:?}"));
                    assert_eq!(hex(&back[..n]), hex(&hex_field(&r, "P")), "{at}");
                    count(&mut tally, format!("{mode} {bits} AD: unwrapped"));
                }
            }
        }
    }
    println!("{tally:#?}");
    for mode in ["KW", "KWP"] {
        for bits in [128, 192, 256] {
            assert_eq!(
                tally[&format!("{mode} {bits} AE: wrapped and unwrapped")],
                500
            );
            assert_eq!(tally[&format!("{mode} {bits} AD: unwrapped")], 400);
            assert_eq!(tally[&format!("{mode} {bits} AD: FAIL refused")], 100);
        }
    }
}
