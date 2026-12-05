//! FrodoKEM-1344 against the designers' known-answer tests.
//!
//! The KAT files, microsoft/PQCrypto-LWEKE at 6f92cb7 (`FrodoKEM/KAT/`), are
//! 17 MB each and not in the repository. `testvectors/frodokem-1344-shake.json`
//! and `-aes.json` keep, for every one of their 100 cases, the DRBG seed, the
//! shared secret, and SHA-256 of the public key, secret key and ciphertext;
//! `scripts/gen_frodokem_vectors.py` made them from the pinned files.
//!
//! The designers' generator seeds NIST's `rng.c` -- SP 800-90A CTR_DRBG over
//! AES-256 without a derivation function, from a 48-byte seed and no
//! personalization -- and `crypto_kem_keypair` draws 112 bytes from it, then
//! `crypto_kem_enc` 96. `ic_drbg::CtrDrbg` is that DRBG: `instantiate` with
//! the seed, then one `generate` per draw, with no additional input, is
//! `randombytes_init` and `randombytes`. If it were not, no case would pass.

#![cfg(not(ic_approved_only))]

use ic_core::traits::internal::Digest;
use ic_core::traits::Drbg;
use ic_drbg::CtrDrbg;
use ic_frodokem::{
    FrodoKem1344Aes, FrodoKem1344Shake, CIPHERTEXT_LEN, ENCAPS_RANDOMNESS_LEN,
    KEYGEN_RANDOMNESS_LEN, PUBLIC_KEY_LEN, SECRET_KEY_LEN, SHARED_SECRET_LEN,
};
use ic_vectors::{hex, hex_field, VectorFile};

type Keygen = fn(
    &[u8; KEYGEN_RANDOMNESS_LEN],
    &mut [u8; PUBLIC_KEY_LEN],
    &mut [u8; SECRET_KEY_LEN],
) -> ic_core::Result<()>;
type Encaps = fn(
    &[u8; ENCAPS_RANDOMNESS_LEN],
    &[u8; PUBLIC_KEY_LEN],
    &mut [u8; CIPHERTEXT_LEN],
    &mut [u8; SHARED_SECRET_LEN],
) -> ic_core::Result<()>;
type Decaps = fn(
    &[u8; SECRET_KEY_LEN],
    &[u8; CIPHERTEXT_LEN],
    &mut [u8; SHARED_SECRET_LEN],
) -> ic_core::Result<()>;

/// One variant's functions.
struct Variant {
    name: &'static str,
    keygen: Keygen,
    encaps: Encaps,
    decaps: Decaps,
}

const SHAKE: Variant = Variant {
    name: "frodokem-1344-shake",
    keygen: FrodoKem1344Shake::keygen_deterministic,
    encaps: FrodoKem1344Shake::encapsulate_deterministic,
    decaps: FrodoKem1344Shake::decapsulate,
};

const AES: Variant = Variant {
    name: "frodokem-1344-aes",
    keygen: FrodoKem1344Aes::keygen_deterministic,
    encaps: FrodoKem1344Aes::encapsulate_deterministic,
    decaps: FrodoKem1344Aes::decapsulate,
};

/// What one case produces.
struct Outputs {
    pk: Box<[u8; PUBLIC_KEY_LEN]>,
    sk: Box<[u8; SECRET_KEY_LEN]>,
    ct: Box<[u8; CIPHERTEXT_LEN]>,
    ss: [u8; SHARED_SECRET_LEN],
}

fn boxed<const N: usize>() -> Box<[u8; N]> {
    vec![0u8; N].into_boxed_slice().try_into().unwrap()
}

/// The two draws the KAT generator makes from `rng.c` seeded with `seed`.
fn drbg_draws(seed: &[u8]) -> ([u8; KEYGEN_RANDOMNESS_LEN], [u8; ENCAPS_RANDOMNESS_LEN]) {
    let mut drbg = CtrDrbg::instantiate(seed, &[], &[]).unwrap();
    let mut keygen = [0u8; KEYGEN_RANDOMNESS_LEN];
    let mut encaps = [0u8; ENCAPS_RANDOMNESS_LEN];
    drbg.generate(&[], &mut keygen).unwrap();
    drbg.generate(&[], &mut encaps).unwrap();
    (keygen, encaps)
}

/// Key generation, encapsulation and decapsulation of one case, requiring
/// decapsulation to agree with encapsulation.
fn run(v: &Variant, seed: &[u8]) -> Outputs {
    let (keygen, encaps) = drbg_draws(seed);
    let mut out = Outputs {
        pk: boxed(),
        sk: boxed(),
        ct: boxed(),
        ss: [0u8; SHARED_SECRET_LEN],
    };
    (v.keygen)(&keygen, &mut out.pk, &mut out.sk).unwrap();
    (v.encaps)(&encaps, &out.pk, &mut out.ct, &mut out.ss).unwrap();
    let mut received = [0u8; SHARED_SECRET_LEN];
    (v.decaps)(&out.sk, &out.ct, &mut received).unwrap();
    assert_eq!(received, out.ss, "{}: decapsulation disagrees", v.name);
    out
}

fn sha256(data: &[u8]) -> String {
    let mut h = ic_hash::Sha256::new();
    h.update(data);
    hex(h.finalize().as_ref())
}

/// The cases of `file` this build runs: all of them in release, every
/// tenth in a debug build, where a FrodoKEM-1344 case takes seconds. The
/// release run is the one that establishes the claim; docs/FIPS.md records
/// it.
fn chosen(count: usize) -> bool {
    !cfg!(debug_assertions) || count.is_multiple_of(10)
}

fn compact_vectors(v: &Variant) {
    let file = VectorFile::load(v.name)
        .unwrap_or_else(|| panic!("testvectors/{}.json is missing; it is bundled", v.name));
    assert_eq!(file.algorithm, v.name);
    assert_eq!(file.cases.len(), 100, "every case of the KAT file");
    let mut checked = 0;
    for (index, case) in file.cases.iter().enumerate() {
        assert_eq!(case["count"], index.to_string());
        if !chosen(index) {
            continue;
        }
        let seed = hex_field(case, "seed");
        assert_eq!(seed.len(), 48);
        let out = run(v, &seed);
        assert_eq!(
            sha256(&out.pk[..]),
            case["pk_sha256"],
            "{} count {index}: pk",
            v.name
        );
        assert_eq!(
            sha256(&out.sk[..]),
            case["sk_sha256"],
            "{} count {index}: sk",
            v.name
        );
        assert_eq!(
            sha256(&out.ct[..]),
            case["ct_sha256"],
            "{} count {index}: ct",
            v.name
        );
        assert_eq!(hex(&out.ss), case["ss"], "{} count {index}: ss", v.name);
        checked += 1;
    }
    println!("{}: {checked} of 100 known-answer cases reproduced", v.name);
}

#[test]
fn frodokem_1344_shake_reproduces_the_designers_kats() {
    compact_vectors(&SHAKE);
}

#[test]
fn frodokem_1344_aes_reproduces_the_designers_kats() {
    compact_vectors(&AES);
}

/// Each type's self-test passes, and its randomness is what the DRBG gives
/// for count 0: the self-test's constants are derived, not transcribed.
#[test]
fn the_self_tests_pass() {
    use ic_core::traits::SelfTest;
    FrodoKem1344Shake::self_test().unwrap();
    FrodoKem1344Aes::self_test().unwrap();
}

/// The designers' complete KAT files, every byte of every field of every
/// case, read from the directory `IC_FRODOKEM_KAT_DIR` names (the files as
/// downloaded, under their own names or with `FrodoKEM_KAT_` in front).
/// Their SHA-256 must be the pinned ones. Ignored by default: the files are
/// not in the repository. Run with
///
/// ```text
/// IC_FRODOKEM_KAT_DIR=... cargo test -p ic-frodokem --release --test kat -- --ignored
/// ```
#[test]
#[ignore = "needs the 17 MB KAT files; set IC_FRODOKEM_KAT_DIR"]
fn full_kat_files() {
    let dir = std::path::PathBuf::from(
        std::env::var("IC_FRODOKEM_KAT_DIR").expect("set IC_FRODOKEM_KAT_DIR"),
    );
    for (v, name, title, pinned) in [
        (
            &SHAKE,
            "PQCkemKAT_43088_shake.rsp",
            "FrodoKEM-1344-SHAKE",
            "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd",
        ),
        (
            &AES,
            "PQCkemKAT_43088.rsp",
            "FrodoKEM-1344-AES",
            "1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34",
        ),
    ] {
        let raw = [name.to_string(), format!("FrodoKEM_KAT_{name}")]
            .iter()
            .find_map(|n| std::fs::read(dir.join(n)).ok())
            .unwrap_or_else(|| panic!("{name} is not in {}", dir.display()));
        assert_eq!(sha256(&raw), pinned, "{name} is not the pinned file");
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with(&format!("# {title}")));
        let mut checked = 0;
        for item in ic_vectors::parse_rsp(&text) {
            let ic_vectors::RspItem::Record(case) = item else {
                panic!("{name}: no headers expected");
            };
            let count = &case["count"];
            let field = |k: &str| hex_field(&case, k);
            let out = run(v, &field("seed"));
            assert_eq!(
                hex(&out.pk[..]),
                hex(&field("pk")),
                "{name} count {count}: pk"
            );
            assert_eq!(
                hex(&out.sk[..]),
                hex(&field("sk")),
                "{name} count {count}: sk"
            );
            assert_eq!(
                hex(&out.ct[..]),
                hex(&field("ct")),
                "{name} count {count}: ct"
            );
            assert_eq!(hex(&out.ss), hex(&field("ss")), "{name} count {count}: ss");
            checked += 1;
        }
        assert_eq!(checked, 100, "{name}");
        println!("{name}: all 100 cases match byte for byte");
    }
}
