//! FrodoKEM and eFrodoKEM, at every size and with both generators of `A`,
//! against the designers' known-answer tests.
//!
//! The KAT files, microsoft/PQCrypto-LWEKE at 6f92cb7 (`FrodoKEM/KAT/` and
//! `eFrodoKEM/KAT/`), are 8 to 17 MB each and not in the repository.
//! `testvectors/<id>.json`, one per set, keeps for every one of their 100
//! cases the DRBG seed, the shared secret, and SHA-256 of the public key,
//! secret key and ciphertext; `scripts/gen_frodokem_vectors.py` made them
//! from the pinned files.
//!
//! The designers' generator seeds NIST's `rng.c` -- SP 800-90A CTR_DRBG over
//! AES-256 without a derivation function, from a 48-byte seed and no
//! personalization -- and `crypto_kem_keypair` draws `s || seedSE || z` from
//! it (112 bytes for FrodoKEM-1344), then `crypto_kem_enc` `u || salt` (96);
//! eFrodoKEM's `crypto_kem_keypair_enc` draws the same two, without the
//! salt and with the shorter `seedSE`. `ic_drbg::CtrDrbg` is that DRBG: `instantiate` with
//! the seed, then one `generate` per draw, with no additional input, is
//! `randombytes_init` and `randombytes`. If it were not, no case would pass.

#![cfg(not(ic_approved_only))]

use ic_core::traits::internal::Digest;
use ic_core::traits::Drbg;
use ic_drbg::CtrDrbg;
use ic_frodokem::{
    EFrodoKem1344Aes, EFrodoKem1344Shake, EFrodoKem640Aes, EFrodoKem640Shake, EFrodoKem976Aes,
    EFrodoKem976Shake, FrodoKem1344Aes, FrodoKem1344Shake, FrodoKem640Aes, FrodoKem640Shake,
    FrodoKem976Aes, FrodoKem976Shake,
};
use ic_vectors::{hex, hex_field, VectorFile};

type Keygen = fn(&[u8], &mut [u8], &mut [u8]) -> ic_core::Result<()>;
type Encaps = fn(&[u8], &[u8], &mut [u8], &mut [u8]) -> ic_core::Result<()>;
type Decaps = fn(&[u8], &[u8], &mut [u8]) -> ic_core::Result<()>;
type SelfTestFn = fn() -> ic_core::Result<()>;

/// One parameter set's deterministic functions, on slices, and its sizes:
/// public key, secret key, ciphertext, shared secret, and the two draws of
/// randomness.
struct Variant {
    name: &'static str,
    keygen: Keygen,
    encaps: Encaps,
    decaps: Decaps,
    self_test: SelfTestFn,
    sizes: [usize; 6],
    /// The KAT file, as `scripts/gen_frodokem_vectors.py` names it in a
    /// flattened download, its title line, and its pinned SHA-256.
    file: &'static str,
    title: &'static str,
    pinned: &'static str,
}

macro_rules! variant {
    ($t:ident, $file:literal, $title:literal, $pinned:literal) => {
        Variant {
            name: <$t as ic_core::traits::Algorithm>::ID,
            keygen: |r, pk, sk| {
                $t::keygen_deterministic(
                    r.try_into().unwrap(),
                    pk.try_into().unwrap(),
                    sk.try_into().unwrap(),
                )
            },
            encaps: |r, pk, ct, ss| {
                $t::encapsulate_deterministic(
                    r.try_into().unwrap(),
                    pk.try_into().unwrap(),
                    ct.try_into().unwrap(),
                    ss.try_into().unwrap(),
                )
            },
            decaps: |sk, ct, ss| $t::decapsulate_slices(sk, ct, ss),
            self_test: <$t as ic_core::traits::SelfTest>::self_test,
            sizes: [
                $t::PUBLIC_KEY_LEN,
                $t::SECRET_KEY_LEN,
                $t::CIPHERTEXT_LEN,
                $t::SHARED_SECRET_LEN,
                $t::KEYGEN_RANDOMNESS_LEN,
                $t::ENCAPS_RANDOMNESS_LEN,
            ],
            file: $file,
            title: $title,
            pinned: $pinned,
        }
    };
}

/// Every set, with its KAT file: microsoft/PQCrypto-LWEKE at 6f92cb7,
/// `FrodoKEM/KAT/` and `eFrodoKEM/KAT/`, flattened with the directory in
/// front, as testvectors/README.md records. The eFrodoKEM files' title lines
/// name the set without the "e".
fn variants() -> [Variant; 12] {
    [
        variant!(
            FrodoKem640Shake,
            "FrodoKEM_KAT_PQCkemKAT_19888_shake.rsp",
            "FrodoKEM-640-SHAKE",
            "712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d"
        ),
        variant!(
            FrodoKem640Aes,
            "FrodoKEM_KAT_PQCkemKAT_19888.rsp",
            "FrodoKEM-640-AES",
            "ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4"
        ),
        variant!(
            FrodoKem976Shake,
            "FrodoKEM_KAT_PQCkemKAT_31296_shake.rsp",
            "FrodoKEM-976-SHAKE",
            "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0"
        ),
        variant!(
            FrodoKem976Aes,
            "FrodoKEM_KAT_PQCkemKAT_31296.rsp",
            "FrodoKEM-976-AES",
            "d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd"
        ),
        variant!(
            FrodoKem1344Shake,
            "FrodoKEM_KAT_PQCkemKAT_43088_shake.rsp",
            "FrodoKEM-1344-SHAKE",
            "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd"
        ),
        variant!(
            FrodoKem1344Aes,
            "FrodoKEM_KAT_PQCkemKAT_43088.rsp",
            "FrodoKEM-1344-AES",
            "1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34"
        ),
        variant!(
            EFrodoKem640Shake,
            "eFrodoKEM_KAT_PQCkemKAT_19888_shake.rsp",
            "FrodoKEM-640-SHAKE",
            "604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa"
        ),
        variant!(
            EFrodoKem640Aes,
            "eFrodoKEM_KAT_PQCkemKAT_19888.rsp",
            "FrodoKEM-640-AES",
            "d1e69503e9042f9484b6e01a466865baa607471c63d7e45d2409f639ba161206"
        ),
        variant!(
            EFrodoKem976Shake,
            "eFrodoKEM_KAT_PQCkemKAT_31296_shake.rsp",
            "FrodoKEM-976-SHAKE",
            "32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c"
        ),
        variant!(
            EFrodoKem976Aes,
            "eFrodoKEM_KAT_PQCkemKAT_31296.rsp",
            "FrodoKEM-976-AES",
            "32ed6b1622c845b487c3170ce6878df7baae07e90bd2819a19e5960ce04a55f7"
        ),
        variant!(
            EFrodoKem1344Shake,
            "eFrodoKEM_KAT_PQCkemKAT_43088_shake.rsp",
            "FrodoKEM-1344-SHAKE",
            "591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96"
        ),
        variant!(
            EFrodoKem1344Aes,
            "eFrodoKEM_KAT_PQCkemKAT_43088.rsp",
            "FrodoKEM-1344-AES",
            "9756f7c8cc88d7048ff6e81fa66425bb1392e35c1d30016c190dba17de15221a"
        ),
    ]
}

fn variant(name: &str) -> Variant {
    variants().into_iter().find(|v| v.name == name).unwrap()
}

/// What one case produces.
struct Outputs {
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

/// The two draws the KAT generator makes from `rng.c` seeded with `seed`,
/// at the set's lengths.
fn drbg_draws(v: &Variant, seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut drbg = CtrDrbg::instantiate(seed, &[], &[]).unwrap();
    let mut keygen = vec![0u8; v.sizes[4]];
    let mut encaps = vec![0u8; v.sizes[5]];
    drbg.generate(&[], &mut keygen).unwrap();
    drbg.generate(&[], &mut encaps).unwrap();
    (keygen, encaps)
}

/// Key generation, encapsulation and decapsulation of one case, requiring
/// decapsulation to agree with encapsulation.
fn run(v: &Variant, seed: &[u8]) -> Outputs {
    let (keygen, encaps) = drbg_draws(v, seed);
    let [pk, sk, ct, ss, _, _] = v.sizes;
    let mut out = Outputs {
        pk: vec![0u8; pk],
        sk: vec![0u8; sk],
        ct: vec![0u8; ct],
        ss: vec![0u8; ss],
    };
    (v.keygen)(&keygen, &mut out.pk, &mut out.sk).unwrap();
    (v.encaps)(&encaps, &out.pk, &mut out.ct, &mut out.ss).unwrap();
    let mut received = vec![0u8; ss];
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

fn compact_vectors(name: &str) {
    let v = variant(name);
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
        let out = run(&v, &seed);
        assert_eq!(
            sha256(&out.pk),
            case["pk_sha256"],
            "{} count {index}: pk",
            v.name
        );
        assert_eq!(
            sha256(&out.sk),
            case["sk_sha256"],
            "{} count {index}: sk",
            v.name
        );
        assert_eq!(
            sha256(&out.ct),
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
fn frodokem_640_shake_reproduces_the_designers_kats() {
    compact_vectors("frodokem-640-shake");
}

#[test]
fn frodokem_640_aes_reproduces_the_designers_kats() {
    compact_vectors("frodokem-640-aes");
}

#[test]
fn frodokem_976_shake_reproduces_the_designers_kats() {
    compact_vectors("frodokem-976-shake");
}

#[test]
fn frodokem_976_aes_reproduces_the_designers_kats() {
    compact_vectors("frodokem-976-aes");
}

#[test]
fn frodokem_1344_shake_reproduces_the_designers_kats() {
    compact_vectors("frodokem-1344-shake");
}

#[test]
fn frodokem_1344_aes_reproduces_the_designers_kats() {
    compact_vectors("frodokem-1344-aes");
}

#[test]
fn efrodokem_640_shake_reproduces_the_designers_kats() {
    compact_vectors("efrodokem-640-shake");
}

#[test]
fn efrodokem_640_aes_reproduces_the_designers_kats() {
    compact_vectors("efrodokem-640-aes");
}

#[test]
fn efrodokem_976_shake_reproduces_the_designers_kats() {
    compact_vectors("efrodokem-976-shake");
}

#[test]
fn efrodokem_976_aes_reproduces_the_designers_kats() {
    compact_vectors("efrodokem-976-aes");
}

#[test]
fn efrodokem_1344_shake_reproduces_the_designers_kats() {
    compact_vectors("efrodokem-1344-shake");
}

#[test]
fn efrodokem_1344_aes_reproduces_the_designers_kats() {
    compact_vectors("efrodokem-1344-aes");
}

/// Each type's self-test passes, and its randomness is what the DRBG gives
/// for count 0: the self-test's constants are derived, not transcribed.
#[test]
fn the_self_tests_pass() {
    for v in variants() {
        (v.self_test)().unwrap_or_else(|e| panic!("{}: {e:?}", v.name));
    }
}

/// The designers' complete KAT files, every byte of every field of every
/// case, read from the directory `IC_FRODOKEM_KAT_DIR` names. FrodoKEM's
/// files are accepted under their own names or with `FrodoKEM_KAT_` in
/// front; eFrodoKEM's, which have the same names, only with
/// `eFrodoKEM_KAT_` in front. Their SHA-256 must be the pinned ones. A set
/// whose file is absent is reported and skipped, but at least one must be
/// present. Ignored by default: the files are not in the repository. Run
/// with
///
/// ```text
/// IC_FRODOKEM_KAT_DIR=... cargo test -p ic-frodokem --release --test kat -- --ignored
/// ```
#[test]
#[ignore = "needs the 8 to 17 MB KAT files; set IC_FRODOKEM_KAT_DIR"]
fn full_kat_files() {
    let dir = std::path::PathBuf::from(
        std::env::var("IC_FRODOKEM_KAT_DIR").expect("set IC_FRODOKEM_KAT_DIR"),
    );
    let mut files = 0;
    for v in variants() {
        let mut names = vec![v.file.to_string()];
        if let Some(plain) = v.file.strip_prefix("FrodoKEM_KAT_") {
            names.push(plain.to_string());
        }
        let Some(raw) = names.iter().find_map(|n| std::fs::read(dir.join(n)).ok()) else {
            println!(
                "{}: {} is not in {}; skipped",
                v.name,
                v.file,
                dir.display()
            );
            continue;
        };
        let name = v.file;
        assert_eq!(sha256(&raw), v.pinned, "{name} is not the pinned file");
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with(&format!("# {}", v.title)));
        let mut checked = 0;
        for item in ic_vectors::parse_rsp(&text) {
            let ic_vectors::RspItem::Record(case) = item else {
                panic!("{name}: no headers expected");
            };
            let count = &case["count"];
            let field = |k: &str| hex_field(&case, k);
            let out = run(&v, &field("seed"));
            assert_eq!(hex(&out.pk), hex(&field("pk")), "{name} count {count}: pk");
            assert_eq!(hex(&out.sk), hex(&field("sk")), "{name} count {count}: sk");
            assert_eq!(hex(&out.ct), hex(&field("ct")), "{name} count {count}: ct");
            assert_eq!(hex(&out.ss), hex(&field("ss")), "{name} count {count}: ss");
            checked += 1;
        }
        assert_eq!(checked, 100, "{name}");
        files += 1;
        println!("{} ({name}): all 100 cases match byte for byte", v.name);
    }
    assert!(files > 0, "no KAT file in {}", dir.display());
    println!("{files} of 12 files checked");
}
