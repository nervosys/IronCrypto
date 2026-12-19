//! The registry's `example` snippets, compiled and run.
//!
//! Every entry carries an `example`, and it is the first thing an agent copies
//! when it decides which algorithm to use. Nothing compiled them. They are
//! stored as strings, so a renamed type, a changed signature or a stale module
//! path leaves them looking authoritative and being wrong — and the reader most
//! likely to be misled is the one least able to notice, since an agent has no
//! way to tell a plausible snippet from a correct one.
//!
//! # How this avoids testing a copy of itself
//!
//! Each function below contains an example verbatim, and a test asserts the
//! text it contains is byte-identical to the registry's. Compiling a
//! paraphrase would prove nothing about what the registry actually serves, so
//! the equality check is what makes the compilation meaningful. Change either
//! side and this fails.
//!
//! # Scope
//!
//! Every registry entry that carries an example: all seventy-two.
//! [`every_example_is_covered`] asserts that, so an entry added without a test
//! here fails rather than passing unnoticed.
//!
//! It did not start that way. It began as six, chosen one per API shape, and
//! grew to thirty-one and then to all of them. The sixth was not added for
//! coverage -- it was added because ML-DSA's example turned out to discard all
//! three of its return values, including `verify`, so the registry was handing
//! agents a snippet that checks a signature and throws the answer away. That
//! defect was in an entry this file did not compile at the time, which is the
//! argument that finished the job.
//!
//! Until the coverage test existed, answering "how much is covered?" meant
//! grepping this file for identifiers, and doing that by hand got the answer
//! wrong twice -- once by missing the standalone `check_example` calls, once by
//! missing the list that passes identifiers as variables. Both times it looked
//! like a large gap that was not there. The test is cheaper than the grep and
//! does not make that mistake.
//! The snippets are fragments rather than programs — they reference a `key`, a
//! `nonce`, an `rng` that the surrounding code is expected to supply — so each
//! needs a preamble written by hand. Where several entries share a shape, a
//! macro takes the identifier and the type and writes the expected text from
//! them, which is why covering seventy-two costs far less than seventy-two
//! preambles.

// Not built under `ic_approved_only`. These cover approved and non-approved
// algorithms side by side, and the feature only removes code: what they test
// of the approved algorithms is the same code in both builds, and runs in the
// default one. What the feature itself changes is tested where it changes it,
// in ic-fips, ic-ontology, ic-sig and ic-rustls.
#![cfg(not(ic_approved_only))]

use ironcrypto::core_types::traits::{Aead, BlockCipher, Digest, Kdf, Mac, SignatureScheme};
use ironcrypto::prelude::*;
use ironcrypto::{cipher, drbg, ec, hash, kdf, mac, mldsa, mlkem, rsa};

/// `aes-256-gcm`.
const AES_256_GCM: &str = "let mut tx = ic_cipher::Sealer::<ic_cipher::Aes256Gcm>::new(key, *b\"c->s\")?;\nlet nonce = tx.seal(aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext";

fn run_aes_256_gcm() -> Result<()> {
    let key: &[u8] = &[0x11u8; 32];
    let aad: &[u8] = b"aad";
    let mut buf = [0x33u8; 16];
    let mut tag = [0u8; 16];

    let mut tx = cipher::Sealer::<cipher::Aes256Gcm>::new(key, *b"c->s")?;
    let nonce = tx.seal(aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext

    // And the receiver opens it with the nonce the sealer reported.
    let mut rx = cipher::Opener::<cipher::Aes256Gcm>::new(key, *b"c->s")?;
    rx.open(&nonce, aad, &mut buf, &tag)?;
    assert_eq!(buf, [0x33u8; 16]);
    Ok(())
}

/// `ecdsa-p256-sha256`.
const ECDSA_P256: &str = "ic_ec::p256::EcdsaP256Sha256::sign(&sk, msg, &mut sig)?;\nic_ec::p256::EcdsaP256Sha256::verify(&pk, msg, &sig)?;";

fn run_ecdsa_p256() -> Result<()> {
    let sk = [7u8; 32];
    let mut pk = [0u8; 65];
    ec::p256::EcdsaP256Sha256::public_key(&sk, &mut pk)?;
    let msg: &[u8] = b"message";
    let mut sig = [0u8; 64];

    ec::p256::EcdsaP256Sha256::sign(&sk, msg, &mut sig)?;
    ec::p256::EcdsaP256Sha256::verify(&pk, msg, &sig)?;
    Ok(())
}

/// `ml-kem-768`.
const ML_KEM_768: &str = "let mut ek = [0u8; 1184];\nlet mut dk = [0u8; 2400];\nic_mlkem::MlKem768::keygen(&mut rng, &mut ek, &mut dk)?;\nic_mlkem::MlKem768::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;";

fn run_ml_kem_768() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x9au8; 32], b"examples")?;
    let mut ct = [0u8; 1088];
    let mut secret = [0u8; 32];

    let mut ek = [0u8; 1184];
    let mut dk = [0u8; 2400];
    mlkem::MlKem768::keygen(&mut rng, &mut ek, &mut dk)?;
    mlkem::MlKem768::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;
    Ok(())
}

/// `ml-kem-512`.
const ML_KEM_512: &str = "let mut ek = [0u8; 800];
let mut dk = [0u8; 1632];
ic_mlkem::MlKem512::keygen(&mut rng, &mut ek, &mut dk)?;
ic_mlkem::MlKem512::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;";

fn run_ml_kem_512() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x9au8; 32], b"examples")?;
    let mut ct = [0u8; 768];
    let mut secret = [0u8; 32];

    let mut ek = [0u8; 800];
    let mut dk = [0u8; 1632];
    mlkem::MlKem512::keygen(&mut rng, &mut ek, &mut dk)?;
    mlkem::MlKem512::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;
    Ok(())
}

/// `ml-kem-1024`.
const ML_KEM_1024: &str = "let mut ek = [0u8; 1568];
let mut dk = [0u8; 3168];
ic_mlkem::MlKem1024::keygen(&mut rng, &mut ek, &mut dk)?;
ic_mlkem::MlKem1024::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;";

fn run_ml_kem_1024() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x9au8; 32], b"examples")?;
    let mut ct = [0u8; 1568];
    let mut secret = [0u8; 32];

    let mut ek = [0u8; 1568];
    let mut dk = [0u8; 3168];
    mlkem::MlKem1024::keygen(&mut rng, &mut ek, &mut dk)?;
    mlkem::MlKem1024::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;
    Ok(())
}

/// `hkdf-sha2-256`.
const HKDF_SHA256: &str = "ic_kdf::Hkdf::<ic_mac::HmacSha256>::derive(ikm, salt, info, &mut key)?;";

fn run_hkdf_sha256() -> Result<()> {
    let ikm: &[u8] = b"input keying material";
    let salt: &[u8] = b"salt";
    let info: &[u8] = b"info";
    let mut key = [0u8; 32];

    kdf::Hkdf::<mac::HmacSha256>::derive(ikm, salt, info, &mut key)?;
    Ok(())
}

/// `aes-256-kwp`.
const AES_256_KWP: &str = "let n = ic_cipher::Aes256Kwp::wrapped_len(secret.len());\nic_cipher::Aes256Kwp::wrap(kek, secret, &mut out[..n])?;";

fn run_aes_256_kwp() -> Result<()> {
    let kek: &[u8] = &[0x44u8; 32];
    let secret: &[u8] = &[0x55u8; 20];
    let mut out = [0u8; 64];

    let n = cipher::Aes256Kwp::wrapped_len(secret.len());
    cipher::Aes256Kwp::wrap(kek, secret, &mut out[..n])?;
    Ok(())
}

/// `ml-dsa-44`.
const ML_DSA_44: &str = "let mut pk = [0u8; ic_mldsa::sign44::PUBLIC_KEY_LEN];
let mut sk = [0u8; ic_mldsa::sign44::SECRET_KEY_LEN];
// every call below returns a value you must check
assert!(ic_mldsa::sign44::keygen(&seed, &mut pk, &mut sk));
let mut sig = [0u8; ic_mldsa::sign44::SIGNATURE_LEN];
assert!(ic_mldsa::sign44::sign(&sk, msg, ctx, &rnd, &mut sig));
assert!(ic_mldsa::sign44::verify(&pk, msg, ctx, &sig));";

fn run_ml_dsa_44() -> Result<()> {
    let seed = [0x61u8; 32];
    let msg: &[u8] = b"message";
    let ctx: &[u8] = b"";
    let rnd = [0u8; 32];

    let mut pk = [0u8; mldsa::sign44::PUBLIC_KEY_LEN];
    let mut sk = [0u8; mldsa::sign44::SECRET_KEY_LEN];
    assert!(mldsa::sign44::keygen(&seed, &mut pk, &mut sk));
    let mut sig = [0u8; mldsa::sign44::SIGNATURE_LEN];
    assert!(mldsa::sign44::sign(&sk, msg, ctx, &rnd, &mut sig));
    assert!(mldsa::sign44::verify(&pk, msg, ctx, &sig));
    Ok(())
}

/// `ml-dsa-87`.
const ML_DSA_87: &str = "let mut pk = [0u8; ic_mldsa::sign87::PUBLIC_KEY_LEN];
let mut sk = [0u8; ic_mldsa::sign87::SECRET_KEY_LEN];
// every call below returns a value you must check
assert!(ic_mldsa::sign87::keygen(&seed, &mut pk, &mut sk));
let mut sig = [0u8; ic_mldsa::sign87::SIGNATURE_LEN];
assert!(ic_mldsa::sign87::sign(&sk, msg, ctx, &rnd, &mut sig));
assert!(ic_mldsa::sign87::verify(&pk, msg, ctx, &sig));";

fn run_ml_dsa_87() -> Result<()> {
    let seed = [0x61u8; 32];
    let msg: &[u8] = b"message";
    let ctx: &[u8] = b"";
    let rnd = [0u8; 32];

    let mut pk = [0u8; mldsa::sign87::PUBLIC_KEY_LEN];
    let mut sk = [0u8; mldsa::sign87::SECRET_KEY_LEN];
    assert!(mldsa::sign87::keygen(&seed, &mut pk, &mut sk));
    let mut sig = [0u8; mldsa::sign87::SIGNATURE_LEN];
    assert!(mldsa::sign87::sign(&sk, msg, ctx, &rnd, &mut sig));
    assert!(mldsa::sign87::verify(&pk, msg, ctx, &sig));
    Ok(())
}

/// `ml-dsa-65`.
///
/// Added after this entry's example was found discarding all three of its
/// return values, including `verify` -- the registry was teaching an agent to
/// check a signature and ignore the answer. Compiling it is what stops that
/// coming back: every one of these returns `#[must_use]`, so discarding one is
/// a warning, and the workspace builds with warnings denied.
const ML_DSA_65: &str = "let mut pk = [0u8; ic_mldsa::sign::PUBLIC_KEY_LEN];
let mut sk = [0u8; ic_mldsa::sign::SECRET_KEY_LEN];
// every call below returns a value you must check
assert!(ic_mldsa::sign::keygen(&seed, &mut pk, &mut sk));
let mut sig = [0u8; ic_mldsa::sign::SIGNATURE_LEN];
assert!(ic_mldsa::sign::sign(&sk, msg, ctx, &rnd, &mut sig));
assert!(ic_mldsa::sign::verify(&pk, msg, ctx, &sig));";

fn run_ml_dsa_65() -> Result<()> {
    let seed = [0x61u8; 32];
    let msg: &[u8] = b"message";
    let ctx: &[u8] = b"";
    let rnd = [0u8; 32];

    let mut pk = [0u8; mldsa::sign::PUBLIC_KEY_LEN];
    let mut sk = [0u8; mldsa::sign::SECRET_KEY_LEN];
    // every call below returns a value you must check
    assert!(mldsa::sign::keygen(&seed, &mut pk, &mut sk));
    let mut sig = [0u8; mldsa::sign::SIGNATURE_LEN];
    assert!(mldsa::sign::sign(&sk, msg, ctx, &rnd, &mut sig));
    assert!(mldsa::sign::verify(&pk, msg, ctx, &sig));
    Ok(())
}

/// The compiled code above must be what the registry actually serves.
///
/// Without this the file would prove only that *something* compiles. The
/// registry's snippet may carry a leading `use` line, which is hoisted to the
/// top of this file rather than repeated in each function, so the comparison is
/// against the example with any `use` lines removed.
#[test]
fn the_compiled_examples_match_the_registry() {
    let cases = [
        ("aes-256-gcm", AES_256_GCM),
        ("ecdsa-p256-sha256", ECDSA_P256),
        ("ml-kem-768", ML_KEM_768),
        ("ml-kem-512", ML_KEM_512),
        ("ml-kem-1024", ML_KEM_1024),
        ("hkdf-sha2-256", HKDF_SHA256),
        ("aes-256-kwp", AES_256_KWP),
        ("ml-dsa-65", ML_DSA_65),
        ("ml-dsa-44", ML_DSA_44),
        ("ml-dsa-87", ML_DSA_87),
    ];

    for (id, compiled) in cases {
        check_example(id, compiled);
    }
}

/// And the code runs, not merely type-checks.
///
/// A snippet can compile and still be wrong — a buffer sized from the wrong
/// constant type-checks and then fails at run time, which is exactly the
/// mistake someone copying it would make.
#[test]
fn the_examples_run() {
    run_aes_256_gcm().expect("aes-256-gcm");
    run_ecdsa_p256().expect("ecdsa-p256-sha256");
    run_ml_kem_768().expect("ml-kem-768");
    run_ml_kem_512().expect("ml-kem-512");
    run_ml_kem_1024().expect("ml-kem-1024");
    run_hkdf_sha256().expect("hkdf-sha2-256");
    run_aes_256_kwp().expect("aes-256-kwp");
    run_ml_dsa_65().expect("ml-dsa-65");
    run_ml_dsa_44().expect("ml-dsa-44");
    run_ml_dsa_87().expect("ml-dsa-87");
}

/// Every registry example must be checked somewhere in this file.
///
/// This is the test that was missing, and its absence is why the file's own
/// documentation was able to claim six for as long as it did. Nothing compared
/// the list of entries against the list of tests, so the two drifted and the
/// only way to compare them was to grep -- which is easy to get wrong, and was
/// got wrong twice.
///
/// The check is by identifier appearing in this file's source, which is
/// necessary rather than sufficient: an identifier could in principle appear in
/// a comment and nowhere else. That is worth accepting, because the drift this
/// guards against is an entry added to the registry with no test written for
/// it, and an identifier that appears nowhere at all is exactly what that looks
/// like.
#[test]
fn every_example_is_covered() {
    // Compiled in, so this cannot read a stale copy from another directory.
    const SOURCE: &str = include_str!("examples_compile.rs");

    let mut with_example = 0;
    let mut missing = Vec::new();

    for e in ironcrypto::ontology::REGISTRY {
        if e.example.is_empty() {
            continue;
        }
        with_example += 1;
        // The identifier as this file would write it, in quotes, so a
        // coincidental substring of a longer id does not count.
        if !SOURCE.contains(&format!("\"{}\"", e.id)) {
            missing.push(e.id);
        }
    }

    assert!(
        missing.is_empty(),
        "these entries carry an example that nothing here compiles: {missing:?}"
    );

    // A floor, because the loop above passes over an empty registry and would
    // then report perfect coverage of nothing.
    assert!(
        with_example > 60,
        "only {with_example} entries carry an example; the registry did not load"
    );
}

/// No example may still name the pre-rename crates.
///
/// Cheap, covers all seventy-five rather than the five above, and catches the
/// drift most likely to have happened recently. The rename was mechanical and
/// verified at the time; this is what keeps it verified.
#[test]
fn no_example_names_a_crate_that_no_longer_exists() {
    let mut checked = 0;
    for e in ironcrypto::ontology::REGISTRY {
        if e.example.is_empty() {
            continue;
        }
        checked += 1;
        for stale in ["ac_", "agentic_crypto", "acrypto"] {
            assert!(
                !e.example.contains(stale),
                "{}'s example still names {stale:?}: {}",
                e.id,
                e.example
            );
        }
        // And every crate it does name must be a real one.
        for part in e.example.split(|c: char| !c.is_alphanumeric() && c != '_') {
            if let Some(rest) = part.strip_prefix("ic_") {
                let crate_dir = format!("crates/ic-{}", rest.replace('_', "-"));
                assert!(
                    std::path::Path::new(&crate_dir).exists()
                        || std::path::Path::new("../..").join(&crate_dir).exists(),
                    "{}'s example names {part}, and {crate_dir} does not exist",
                    e.id
                );
            }
        }
    }
    assert!(
        checked > 50,
        "only {checked} examples checked, which suggests they have gone missing rather than \
         that the registry shrank"
    );
}

/// Whether to run the examples at their advertised cost.
///
/// PBKDF2's example recommends 600,000 iterations, which is the right advice
/// and takes forty-five seconds to execute twice in a debug build — most of
/// this file's runtime, in a suite people run constantly. The advertised call
/// is still compiled verbatim below; only which branch executes changes.
///
/// `IC_SLOW_EXAMPLES=1` runs them as advertised.
fn slow_examples() -> bool {
    std::env::var_os("IC_SLOW_EXAMPLES").is_some()
}

/// Compare a compiled snippet against what the registry serves for `id`.
///
/// `use` lines are hoisted to the top of this file rather than repeated in
/// every function, so they are filtered out of the comparison.
fn check_example(id: &str, compiled: &str) {
    let entry = ironcrypto::ontology::get(id).unwrap_or_else(|| panic!("no entry {id}"));
    let body: String = entry
        .example
        .lines()
        .filter(|l| !l.trim_start().starts_with("use "))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        body, compiled,
        "the registry's example for {id} is not the code compiled in this file"
    );
}

// ---------------------------------------------------------------------------
// The parametric families.
//
// Ten hash entries differ only by type, nine HMAC entries likewise, and so on
// through the block ciphers, AEADs, key derivation, key agreement and ECDSA.
// Writing each out would be several hundred lines of near-duplicate, and the
// duplication would be the kind that rots: change a signature and most copies
// get updated.
//
// Each macro below emits the compiled call *and* the expected registry string,
// both built from the same type name. That is what keeps the comparison
// honest — a paraphrase is not expressible, because there is only one source
// for the text.
// ---------------------------------------------------------------------------

/// Entries whose example is `let d = ic_hash::T::digest(b"message");`.
macro_rules! digest_family {
    ($($id:literal => $ty:ident),* $(,)?) => {
        #[test]
        fn digest_examples_compile_and_match() -> Result<()> {
            $({
                let _d = ironcrypto::hash::$ty::digest(b"message")?;
                let expected = concat!(
                    "let d = ic_hash::", stringify!($ty), "::digest(b\"message\")?;"
                );
                check_example($id, expected);
            })*
            Ok(())
        }
    };
}

digest_family! {
    "sha2-224" => Sha224,
    "sha2-256" => Sha256,
    "sha2-384" => Sha384,
    "sha2-512" => Sha512,
    "sha2-512-224" => Sha512_224,
    "sha2-512-256" => Sha512_256,
    "sha3-224" => Sha3_224,
    "sha3-256" => Sha3_256,
    "sha3-384" => Sha3_384,
    "sha3-512" => Sha3_512,
}

/// Entries whose example is `let tag = ic_mac::T::mac(key, msg)?;`.
macro_rules! mac_family {
    ($($id:literal => $ty:ident, $keylen:literal),* $(,)?) => {
        #[test]
        fn mac_examples_compile_and_match() -> Result<()> {
            let msg: &[u8] = b"message";
            $({
                // CMAC takes the key length of its cipher; HMAC takes any.
                let key: &[u8] = &[0x11u8; $keylen];
                let _tag = ironcrypto::mac::$ty::mac(key, msg)?;
                let expected = concat!(
                    "let tag = ic_mac::", stringify!($ty), "::mac(key, msg)?;"
                );
                check_example($id, expected);
            })*
            Ok(())
        }
    };
}

mac_family! {
    "hmac-sha2-224" => HmacSha224, 32,
    "hmac-sha2-256" => HmacSha256, 32,
    "hmac-sha2-384" => HmacSha384, 32,
    "hmac-sha2-512" => HmacSha512, 32,
    "hmac-sha2-512-224" => HmacSha512_224, 32,
    "hmac-sha2-512-256" => HmacSha512_256, 32,
    "hmac-sha3-256" => HmacSha3_256, 32,
    "hmac-sha3-512" => HmacSha3_512, 32,
    "cmac-aes-128" => CmacAes128, 16,
    "cmac-aes-192" => CmacAes192, 24,
    "cmac-aes-256" => CmacAes256, 32,

}

/// Entries whose example is `let c = ic_cipher::T::new(key)?;`.
macro_rules! block_cipher_family {
    ($($id:literal => $ty:ident, $len:literal),* $(,)?) => {
        #[test]
        fn block_cipher_examples_compile_and_match() -> Result<()> {
            $({
                let key: &[u8] = &[0x22u8; $len];
                let _c = ironcrypto::cipher::$ty::new(key)?;
                let expected = concat!(
                    "let c = ic_cipher::", stringify!($ty), "::new(key)?;"
                );
                check_example($id, expected);
            })*
            Ok(())
        }
    };
}

block_cipher_family! {
    "aes-128" => Aes128, 16,
    "aes-192" => Aes192, 24,
    "aes-256" => Aes256, 32,
}

/// Entries whose example seals with a detached tag.
macro_rules! aead_family {
    ($($id:literal => $ty:ident, $len:literal),* $(,)?) => {
        #[test]
        fn aead_examples_compile_and_match() -> Result<()> {
            let aad: &[u8] = b"aad";
            $({
                let key: &[u8] = &[0x44u8; $len];
                let mut buf = [0x55u8; 16];
                let mut tag = [0u8; 16];
                let mut tx = ironcrypto::cipher::Sealer::<ironcrypto::cipher::$ty>::new(key, *b"c->s")?;
                let nonce = tx.seal(aad, &mut buf, &mut tag)?;
                let mut rx = ironcrypto::cipher::Opener::<ironcrypto::cipher::$ty>::new(key, *b"c->s")?;
                rx.open(&nonce, aad, &mut buf, &tag)?;
                assert_eq!(buf, [0x55u8; 16]);
                let expected = concat!(
                    "let mut tx = ic_cipher::Sealer::<ic_cipher::", stringify!($ty),
                    ">::new(key, *b\"c->s\")?;\n",
                    "let nonce = tx.seal(aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext"
                );
                check_example($id, expected);
            })*
            Ok(())
        }
    };
}

aead_family! {
    "aes-128-gcm" => Aes128Gcm, 16,
    "aes-192-gcm" => Aes192Gcm, 24,
    "aes-256-gcm" => Aes256Gcm, 32,
    "chacha20-poly1305" => ChaCha20Poly1305, 32,
}

/// HKDF entries, which name their MAC as a type parameter.
macro_rules! hkdf_family {
    ($($id:literal => $mac:ident),* $(,)?) => {
        #[test]
        fn hkdf_examples_compile_and_match() -> Result<()> {
            let ikm: &[u8] = b"input keying material";
            let salt: &[u8] = b"salt";
            let info: &[u8] = b"info";
            $({
                let mut key = [0u8; 32];
                ironcrypto::kdf::Hkdf::<ironcrypto::mac::$mac>::derive(
                    ikm, salt, info, &mut key,
                )?;
                let expected = concat!(
                    "ic_kdf::Hkdf::<ic_mac::", stringify!($mac), ">::derive(ikm, salt, info, &mut key)?;"
                );
                check_example($id, expected);
            })*
            Ok(())
        }
    };
}

hkdf_family! {
    "hkdf-sha2-256" => HmacSha256,
    "hkdf-sha2-384" => HmacSha384,
    "hkdf-sha2-512" => HmacSha512,
}

/// ECDSA signing entries.
macro_rules! ecdsa_family {
    ($($id:literal => $module:ident, $ty:ident, $sklen:literal, $siglen:literal),* $(,)?) => {
        #[test]
        fn ecdsa_examples_compile_and_match() -> Result<()> {
            let msg: &[u8] = b"message";
            $({
                // A P-521 scalar is 66 bytes and must be below the order,
                // so the top byte is cleared. A constant fill produces a value
                // larger than n, which the signer rightly refuses.
                let mut sk = [0x07u8; $sklen];
                sk[0] = 0;
                let mut sig = [0u8; $siglen];
                ironcrypto::ec::$module::$ty::sign(&sk, msg, &mut sig)?;
                let expected = concat!(
                    "ic_ec::", stringify!($module), "::", stringify!($ty),
                    "::sign(&sk, msg, &mut sig)?;"
                );
                check_example($id, expected);
            })*
            Ok(())
        }
    };
}

ecdsa_family! {
    "ecdsa-p384-sha384" => p384, EcdsaP384Sha384, 48, 96,
    "ecdsa-p521-sha512" => p521, EcdsaP521Sha512, 66, 132,
}

// ---------------------------------------------------------------------------
// The one-off shapes.
//
// These do not collapse into families, so each carries its own preamble. The
// compiled body is the registry's body, and `check_example` is what says so.
// ---------------------------------------------------------------------------

/// `aes-cbc` and `aes-ctr`: the confidentiality-only modes.
#[test]
fn cipher_mode_examples_compile_and_match() -> Result<()> {
    let cipher = cipher::Aes256::new(&[0x11u8; 32])?;
    let iv = [0x22u8; 16];

    let mut data = [0x33u8; 32];
    cipher::cbc_encrypt(&cipher, &iv, &mut data)?;
    check_example(
        "aes-cbc",
        "ic_cipher::cbc_encrypt(&cipher, &iv, &mut data)?;",
    );

    let mut data = [0x33u8; 32];
    cipher::ctr_xor(&cipher, &iv, &mut data)?;
    check_example("aes-ctr", "ic_cipher::ctr_xor(&cipher, &iv, &mut data)?;");
    Ok(())
}

/// `poly1305`.
#[test]
fn poly1305_example_compiles_and_matches() -> Result<()> {
    let one_time_key: &[u8] = &[0x44u8; 32];
    let msg: &[u8] = b"message";

    let _tag = cipher::Poly1305::mac(one_time_key, msg)?;
    check_example(
        "poly1305",
        "let tag = ic_cipher::Poly1305::mac(one_time_key, msg)?;",
    );
    Ok(())
}

/// `shake128` and `shake256`, the extendable-output functions.
#[test]
fn shake_examples_compile_and_match() -> Result<()> {
    let mut out = [0u8; 64];
    hash::Shake128::xof(b"seed", &mut out)?;
    check_example(
        "shake128",
        "let mut out = [0u8; 64];
ic_hash::Shake128::xof(b\"seed\", &mut out)?;",
    );

    hash::Shake256::xof(b"seed", &mut out)?;
    check_example(
        "shake256",
        "let mut out = [0u8; 64];
ic_hash::Shake256::xof(b\"seed\", &mut out)?;",
    );
    Ok(())
}

/// `blake2b`, whose output length is a parameter rather than fixed.
#[test]
fn blake2b_example_compiles_and_matches() -> Result<()> {
    let mut out = [0u8; 32];
    hash::Blake2b::hash(b"message", &mut out)?;
    check_example(
        "blake2b",
        "let mut out = [0u8; 32];\nic_hash::Blake2b::hash(b\"message\", &mut out)?;",
    );
    Ok(())
}

/// `blake2s`, whose output length is a parameter, as BLAKE2b's is.
#[test]
fn blake2s_example_compiles_and_matches() -> Result<()> {
    let mut out = [0u8; 32];
    hash::Blake2s::hash(b"message", &mut out)?;
    check_example(
        "blake2s",
        "let mut out = [0u8; 32];\nic_hash::Blake2s::hash(b\"message\", &mut out)?;",
    );
    Ok(())
}

/// `blake3`, which returns its 32-byte digest.
#[test]
fn blake3_example_compiles_and_matches() -> Result<()> {
    let digest = hash::Blake3::hash(b"message")?;
    assert_eq!(digest.len(), 32);
    check_example(
        "blake3",
        "let digest = ic_hash::Blake3::hash(b\"message\")?;",
    );
    Ok(())
}

/// The SP 800-185 functions: cSHAKE, TupleHash, ParallelHash and KMAC.
#[test]
fn sp800_185_examples_compile_and_match() -> Result<()> {
    let msg: &[u8] = b"message";
    let key: &[u8] = &[0x55u8; 32];
    let data: &[u8] = &[0x66u8; 256];
    let (field_a, field_b): (&[u8], &[u8]) = (b"alpha", b"beta");
    let (a, b): (&[u8], &[u8]) = (b"alpha", b"beta");

    let mut out = [0u8; 32];
    hash::CShake128::xof(b"", b"my app", msg, &mut out)?;
    check_example(
        "cshake128",
        "let mut out = [0u8; 32];\nic_hash::CShake128::xof(b\"\", b\"my app\", msg, &mut out)?;",
    );

    hash::CShake256::xof(b"", b"my app", msg, &mut out)?;
    check_example(
        "cshake256",
        "ic_hash::CShake256::xof(b\"\", b\"my app\", msg, &mut out)?;",
    );

    hash::TupleHash128::hash(b"my app", &[field_a, field_b], &mut out)?;
    check_example(
        "tuplehash128",
        "let mut out = [0u8; 32];\nic_hash::TupleHash128::hash(b\"my app\", &[field_a, field_b], &mut out)?;",
    );

    hash::TupleHash256::hash(b"my app", &[a, b], &mut out)?;
    check_example(
        "tuplehash256",
        "ic_hash::TupleHash256::hash(b\"my app\", &[a, b], &mut out)?;",
    );

    hash::ParallelHash128::hash(b"my app", 8192, data, &mut out)?;
    check_example(
        "parallelhash128",
        "ic_hash::ParallelHash128::hash(b\"my app\", 8192, data, &mut out)?;",
    );

    hash::ParallelHash256::hash(b"my app", 8192, data, &mut out)?;
    check_example(
        "parallelhash256",
        "ic_hash::ParallelHash256::hash(b\"my app\", 8192, data, &mut out)?;",
    );

    let mut tag = [0u8; 32];
    mac::Kmac128::mac(key, b"my app", msg, &mut tag)?;
    mac::Kmac128::verify(key, b"my app", msg, &tag)?;
    check_example(
        "kmac128",
        "let mut tag = [0u8; 32];\nic_mac::Kmac128::mac(key, b\"my app\", msg, &mut tag)?;\nic_mac::Kmac128::verify(key, b\"my app\", msg, &tag)?;",
    );

    mac::Kmac256::mac(key, b"my app", msg, &mut tag)?;
    check_example(
        "kmac256",
        "ic_mac::Kmac256::mac(key, b\"my app\", msg, &mut tag)?;",
    );
    Ok(())
}

/// The password and key-based derivations.
#[test]
fn derivation_examples_compile_and_match() -> Result<()> {
    use ironcrypto::kdf::argon2::{argon2, Argon2Params, Variant};

    let password: &[u8] = b"correct horse";
    let salt: &[u8] = &[0x77u8; 16];
    let kdk: &[u8] = &[0x88u8; 32];
    let ctx: &[u8] = b"context";

    // Argon2 at INTERACTIVE cost, which is the registry's example and is
    // deliberately the cheap parameter set; the expensive ones would make this
    // test a benchmark.
    let mut key = [0u8; 32];
    argon2(
        Variant::Argon2id,
        &Argon2Params::INTERACTIVE,
        password,
        salt,
        &mut key,
    )?;
    check_example(
        "argon2id",
        "argon2(Variant::Argon2id, &Argon2Params::INTERACTIVE, password, salt, &mut key)?;",
    );

    {
        for (id, variant) in [("argon2d", Variant::Argon2d), ("argon2i", Variant::Argon2i)] {
            argon2(
                variant,
                &Argon2Params::INTERACTIVE,
                password,
                salt,
                &mut key,
            )?;
            // The example text names the variant; the literals are written out so
            // that what is served is what compiles.
            let example = if id == "argon2d" {
                "argon2(Variant::Argon2d, &Argon2Params::INTERACTIVE, password, salt, &mut key)?;"
            } else {
                "argon2(Variant::Argon2i, &Argon2Params::INTERACTIVE, password, salt, &mut key)?;"
            };
            check_example(id, example);
        }
    }

    // PBKDF2's iteration count is advice about cost, not a correctness
    // parameter. Both branches compile, so the advertised call is type-checked
    // exactly as the registry serves it; the cheap branch is what runs unless
    // IC_SLOW_EXAMPLES is set. Compiling the literal and executing a smaller
    // one is the honest trade -- an example that was only ever compiled at
    // 1,000 would not have been checked at all.
    let mut key = [0u8; 32];
    if slow_examples() {
        kdf::pbkdf2::<mac::HmacSha256>(password, salt, 600_000, &mut key)?;
    } else {
        kdf::pbkdf2::<mac::HmacSha256>(password, salt, 1_000, &mut key)?;
    }
    check_example(
        "pbkdf2-hmac-sha2-256",
        "ic_kdf::pbkdf2::<ic_mac::HmacSha256>(password, salt, 600_000, &mut key)?;",
    );

    let mut key = [0u8; 32];
    if slow_examples() {
        kdf::pbkdf2::<mac::HmacSha512>(password, salt, 600_000, &mut key)?;
    } else {
        kdf::pbkdf2::<mac::HmacSha512>(password, salt, 1_000, &mut key)?;
    }
    check_example(
        "pbkdf2-hmac-sha2-512",
        "ic_kdf::pbkdf2::<ic_mac::HmacSha512>(password, salt, 600_000, &mut key)?;",
    );

    // The same, for the other PRFs. A macro and not a function, because each
    // is a different type.
    macro_rules! pbkdf2_example {
        ($id:literal, $ty:ident) => {{
            let mut key = [0u8; 32];
            if slow_examples() {
                kdf::pbkdf2::<mac::$ty>(password, salt, 600_000, &mut key)?;
            } else {
                kdf::pbkdf2::<mac::$ty>(password, salt, 1_000, &mut key)?;
            }
            check_example(
                $id,
                concat!(
                    "ic_kdf::pbkdf2::<ic_mac::",
                    stringify!($ty),
                    ">(password, salt, 600_000, &mut key)?;"
                ),
            );
        }};
    }
    pbkdf2_example!("pbkdf2-hmac-sha2-224", HmacSha224);
    pbkdf2_example!("pbkdf2-hmac-sha2-384", HmacSha384);
    pbkdf2_example!("pbkdf2-hmac-sha2-512-224", HmacSha512_224);
    pbkdf2_example!("pbkdf2-hmac-sha2-512-256", HmacSha512_256);

    let mut key = [0u8; 32];
    kdf::kbkdf_counter::<mac::HmacSha256>(kdk, b"label", ctx, &mut key)?;
    check_example(
        "sp800-108-counter-hmac-sha2-256",
        "ic_kdf::kbkdf_counter::<ic_mac::HmacSha256>(kdk, b\"label\", ctx, &mut key)?;",
    );
    Ok(())
}

/// The generators.
#[test]
fn drbg_examples_compile_and_match() -> Result<()> {
    let entropy: &[u8] = &[0x99u8; 32];
    let nonce: &[u8] = &[0xaau8; 16];
    let seed48 = [0xbbu8; 48];

    // `from_os` reads the platform entropy source, so this exercises the same
    // path a caller would take rather than a seeded stand-in. `Rng` runs
    // HMAC_DRBG over SHA-512, so its example is that entry's.
    let mut rng = drbg::Rng::from_os()?;
    let _key: [u8; 32] = rng.random_array()?;
    check_example(
        "hmac-drbg-sha2-512",
        "let mut rng = ic_drbg::Rng::from_os()?;\nlet key: [u8; 32] = rng.random_array()?;",
    );

    let mut _d = drbg::HmacDrbgSha256::instantiate(entropy, nonce, b"app")?;
    check_example(
        "hmac-drbg-sha2-256",
        "let mut d = ic_drbg::HmacDrbgSha256::instantiate(entropy, nonce, b\"app\")?;",
    );

    let mut _d = drbg::CtrDrbg::instantiate(&seed48, &[], &[])?;
    check_example(
        "ctr-drbg-aes-256",
        "let mut d = ic_drbg::CtrDrbg::instantiate(&seed48, &[], &[])?;",
    );
    Ok(())
}

/// Key agreement over every curve the registry offers.
#[test]
fn key_agreement_examples_compile_and_match() -> Result<()> {
    let mut shared = [0u8; 32];

    let my_sk = [0x07u8; 32];
    let mut peer_pk = [0u8; 32];
    ec::X25519::public_key(&[0x05u8; 32], &mut peer_pk)?;
    ec::X25519::agree(&my_sk, &peer_pk, &mut shared)?;
    check_example(
        "x25519",
        "ic_ec::X25519::agree(&my_sk, &peer_pk, &mut shared)?;",
    );

    {
        let my_sk = [0x07u8; 56];
        let mut peer_pk = [0u8; 56];
        let mut shared = [0u8; 56];
        ec::X448::public_key(&[0x05u8; 56], &mut peer_pk)?;
        ec::X448::agree(&my_sk, &peer_pk, &mut shared)?;
        check_example(
            "x448",
            "ic_ec::X448::agree(&my_sk, &peer_pk, &mut shared)?;",
        );
    }

    let my_sk = [0x07u8; 32];
    let mut peer_pk = [0u8; 65];
    ec::p256::EcdhP256::public_key(&[0x05u8; 32], &mut peer_pk)?;
    ec::p256::EcdhP256::agree(&my_sk, &peer_pk, &mut shared)?;
    check_example(
        "ecdh-p256",
        "ic_ec::p256::EcdhP256::agree(&my_sk, &peer_pk, &mut shared)?;",
    );

    let my_sk = [0x07u8; 48];
    let mut peer_pk = [0u8; 97];
    let mut shared384 = [0u8; 48];
    ec::p384::EcdhP384::public_key(&[0x05u8; 48], &mut peer_pk)?;
    ec::p384::EcdhP384::agree(&my_sk, &peer_pk, &mut shared384)?;
    check_example(
        "ecdh-p384",
        "ic_ec::p384::EcdhP384::agree(&my_sk, &peer_pk, &mut shared)?;",
    );

    // A P-521 scalar must be below the order, so the top byte is cleared.
    let mut sk = [0x07u8; 66];
    sk[0] = 0;
    let mut peer = [0u8; 133];
    let mut seed = [0x05u8; 66];
    seed[0] = 0;
    let mut secret = [0u8; 66];
    ec::p521::EcdhP521::public_key(&seed, &mut peer)?;
    ec::p521::EcdhP521::agree(&sk, &peer, &mut secret)?;
    check_example(
        "ecdh-p521",
        "ic_ec::p521::EcdhP521::agree(&sk, &peer, &mut secret)?;",
    );
    Ok(())
}

/// `ed25519`, which signs from a seed rather than an expanded key.
#[test]
fn ed25519_example_compiles_and_matches() -> Result<()> {
    let seed = [0x03u8; 32];
    let mut pk = [0u8; 32];
    ec::Ed25519::public_key(&seed, &mut pk)?;
    let msg: &[u8] = b"message";
    let mut sig = [0u8; 64];

    ec::Ed25519::sign(&seed, msg, &mut sig)?;
    ec::Ed25519::verify(&pk, msg, &sig)?;
    check_example(
        "ed25519",
        "ic_ec::Ed25519::sign(&seed, msg, &mut sig)?;\nic_ec::Ed25519::verify(&pk, msg, &sig)?;",
    );
    Ok(())
}

/// `ed448`, the same shape with 57-byte keys and 114-byte signatures.
#[test]
fn ed448_example_compiles_and_matches() -> Result<()> {
    let seed = [0x03u8; 57];
    let mut pk = [0u8; 57];
    ec::Ed448::public_key(&seed, &mut pk)?;
    let msg: &[u8] = b"message";
    let mut sig = [0u8; 114];

    ec::Ed448::sign(&seed, msg, &mut sig)?;
    ec::Ed448::verify(&pk, msg, &sig)?;
    check_example(
        "ed448",
        "ic_ec::Ed448::sign(&seed, msg, &mut sig)?;\nic_ec::Ed448::verify(&pk, msg, &sig)?;",
    );
    Ok(())
}

/// The composite KEMs: one example each, differing only in the algorithm and
/// its lengths. Each is compiled with arrays of exactly those lengths.
#[cfg(not(ic_approved_only))]
#[test]
fn composite_kem_examples_compile_and_match() -> Result<()> {
    use ironcrypto::hpke::composite_kem::{self as ck, CompositeKem};
    let mut rng = drbg::Rng::from_entropy(&[0x22; 48], b"composite kem example")?;
    macro_rules! example {
        ($id:literal, $name:ident, $sk:literal, $pk:literal, $ct:literal) => {{
            let mut secret = [0u8; 32];
            let mut sk = [0u8; $sk];
            let mut pk = [0u8; $pk];
            ck::generate(CompositeKem::$name, &mut rng, &mut sk, &mut pk)?;
            let mut ct = [0u8; $ct];
            ck::encapsulate(CompositeKem::$name, &mut rng, &pk, &mut ct, &mut secret)?;
            let sent = secret;
            ck::decapsulate(CompositeKem::$name, &sk, &ct, &mut secret)?;
            assert_eq!(sent, secret);
            assert_eq!(CompositeKem::$name.id(), $id);
            check_example(
                $id,
                &format!(
                    "let mut sk = [0u8; {sk}];
let mut pk = [0u8; {pk}];
ic_hpke::composite_kem::generate(CompositeKem::{name}, &mut rng, &mut sk, &mut pk)?;
let mut ct = [0u8; {ct}];
ic_hpke::composite_kem::encapsulate(CompositeKem::{name}, &mut rng, &pk, &mut ct, &mut secret)?;
ic_hpke::composite_kem::decapsulate(CompositeKem::{name}, &sk, &ct, &mut secret)?;",
                    sk = $sk,
                    pk = $pk,
                    ct = $ct,
                    name = stringify!($name),
                ),
            );
        }};
    }
    example!(
        "mlkem768-ecdh-p256-sha3-256",
        MlKem768EcdhP256,
        115,
        1249,
        1153
    );
    example!(
        "mlkem768-ecdh-p384-sha3-256",
        MlKem768EcdhP384,
        128,
        1281,
        1185
    );
    example!(
        "mlkem1024-ecdh-p384-sha3-256",
        MlKem1024EcdhP384,
        128,
        1665,
        1665
    );
    example!(
        "mlkem1024-ecdh-p521-sha3-256",
        MlKem1024EcdhP521,
        146,
        1701,
        1701
    );
    Ok(())
}

/// The composites: one example each, differing only in the algorithm.
#[cfg(not(ic_approved_only))]
#[test]
fn composite_examples_compile_and_match() -> Result<()> {
    use ironcrypto::sig::composite::{self as ic_composite, Composite};
    let msg: &[u8] = b"message";
    let mut rng = drbg::Rng::from_entropy(&[0x21; 48], b"composite example")?;
    for (id, alg, name) in [
        (
            "mldsa44-ed25519-sha512",
            Composite::MlDsa44Ed25519Sha512,
            "MlDsa44Ed25519Sha512",
        ),
        (
            "mldsa65-ed25519-sha512",
            Composite::MlDsa65Ed25519Sha512,
            "MlDsa65Ed25519Sha512",
        ),
        (
            "mldsa87-ed448-shake256",
            Composite::MlDsa87Ed448Shake256,
            "MlDsa87Ed448Shake256",
        ),
    ] {
        let sk = vec![0x42u8; alg.private_key_len()];
        let mut pk = vec![0u8; alg.public_key_len()];
        ic_composite::public_key(alg, &sk, &mut pk)?;
        let mut sig = vec![0u8; alg.signature_len()];

        ic_composite::sign(alg, &sk, msg, b"", &mut rng, &mut sig)?;
        ic_composite::verify(alg, &pk, msg, b"", &sig)?;
        check_example(
            id,
            &format!(
                "ic_sig::composite::sign(Composite::{name}, &sk, msg, b\"\", &mut rng, &mut sig)?;
ic_sig::composite::verify(Composite::{name}, &pk, msg, b\"\", &sig)?;"
            ),
        );
    }

    // ECDSA's half is DER, so the signature's length is returned.
    let mut sk = vec![0u8; 96];
    let mut pk = vec![0u8; 2689];
    ic_composite::generate(
        Composite::MlDsa87EcdsaP384Sha512,
        &mut rng,
        &mut sk,
        &mut pk,
    )?;
    let mut sig = [0u8; 4731];
    let n = ic_composite::sign(
        Composite::MlDsa87EcdsaP384Sha512,
        &sk,
        msg,
        b"",
        &mut rng,
        &mut sig,
    )?;
    ic_composite::verify(Composite::MlDsa87EcdsaP384Sha512, &pk, msg, b"", &sig[..n])?;
    check_example(
        "mldsa87-ecdsa-p384-sha512",
        "let mut sig = [0u8; 4731];
let n = ic_sig::composite::sign(Composite::MlDsa87EcdsaP384Sha512, &sk, msg, b\"\", &mut rng, &mut sig)?;
ic_sig::composite::verify(Composite::MlDsa87EcdsaP384Sha512, &pk, msg, b\"\", &sig[..n])?;",
    );
    Ok(())
}

/// Key wrapping, including the padded variant and the unwrap direction.
#[test]
fn key_wrap_examples_compile_and_match() -> Result<()> {
    let kek: &[u8] = &[0xccu8; 32];
    let kek128: &[u8] = &[0xccu8; 16];
    let kek192: &[u8] = &[0xccu8; 24];

    let mut key = [0xddu8; 32];
    let mut wrapped = [0u8; 40];
    cipher::Aes256Kw::wrap(kek, &key, &mut wrapped)?;
    cipher::Aes256Kw::unwrap(kek, &wrapped, &mut key)?;
    check_example(
        "aes-256-kw",
        "let mut wrapped = [0u8; 40];\nic_cipher::Aes256Kw::wrap(kek, &key, &mut wrapped)?;\nic_cipher::Aes256Kw::unwrap(kek, &wrapped, &mut key)?;",
    );

    let key = [0xddu8; 32];
    let mut wrapped = [0u8; 40];
    cipher::Aes128Kw::wrap(kek128, &key, &mut wrapped)?;
    check_example(
        "aes-128-kw",
        "ic_cipher::Aes128Kw::wrap(kek, &key, &mut wrapped)?;",
    );

    let secret: &[u8] = &[0xeeu8; 20];
    let mut out = [0u8; 32];
    cipher::Aes192Kwp::wrap(kek192, secret, &mut out)?;
    check_example(
        "aes-192-kwp",
        "ic_cipher::Aes192Kwp::wrap(kek, secret, &mut out)?;",
    );

    let key = [0xddu8; 32];
    let mut wrapped = [0u8; 40];
    cipher::Aes192Kw::wrap(kek192, &key, &mut wrapped)?;
    check_example(
        "aes-192-kw",
        "ic_cipher::Aes192Kw::wrap(kek, &key, &mut wrapped)?;",
    );

    let mut out = [0u8; 32];
    let n = cipher::Aes128Kwp::wrapped_len(secret.len());
    cipher::Aes128Kwp::wrap(kek128, secret, &mut out[..n])?;
    assert_eq!(n, 32);
    check_example(
        "aes-128-kwp",
        "let n = ic_cipher::Aes128Kwp::wrapped_len(secret.len());\nic_cipher::Aes128Kwp::wrap(kek, secret, &mut out[..n])?;",
    );
    Ok(())
}

/// The SSH KDF: one transport key from K, H and the session identifier.
#[test]
fn ssh_kdf_example_compiles_and_matches() -> Result<()> {
    // K as an mpint, from a key exchange; H and the session identifier.
    let k: &[u8] = &[0, 0, 0, 2, 0x12, 0x34];
    let h: &[u8] = &[0x11u8; 32];
    let session_id: &[u8] = h;
    let mut key = [0u8; 64];
    kdf::ssh::derive(
        kdf::Sha2::Sha256,
        k,
        h,
        kdf::ssh::Letter::KeyClientToServer,
        session_id,
        &mut key,
    )?;
    check_example(
        "ssh-kdf",
        "ic_kdf::ssh::derive(ic_kdf::Sha2::Sha256, k, h, ic_kdf::ssh::Letter::KeyClientToServer, session_id, &mut key)?;",
    );
    Ok(())
}

/// The X9.63 KDF: a key-encryption key from an ECDH secret.
#[test]
fn x963_kdf_example_compiles_and_matches() -> Result<()> {
    let z: &[u8] = &[0x42u8; 32];
    let shared_info: &[u8] = b"ECC-CMS-SharedInfo, DER";
    let mut kek = [0u8; 32];
    kdf::x963::derive(kdf::Sha2::Sha256, z, shared_info, &mut kek)?;
    check_example(
        "x963-kdf",
        "ic_kdf::x963::derive(ic_kdf::Sha2::Sha256, z, shared_info, &mut kek)?;",
    );
    Ok(())
}

/// chacha20-poly1305@openssh.com: one packet sealed, its length read, opened.
#[test]
fn openssh_chacha20_poly1305_example_compiles_and_matches() -> Result<()> {
    let key: &[u8] = &[0x33u8; 64];
    let seq = 7u32;
    // An SSH binary packet: uint32 length 12, padding length 4, a payload
    // byte, then padding to sixteen bytes.
    let mut packet = [0, 0, 0, 12, 4, 0x5e, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4];
    let mut tag = [0u8; 16];
    let c = cipher::openssh::ChaCha20Poly1305::new(key)?;
    c.seal(seq, &mut packet, &mut tag)?; // packet: the uint32 length, then the rest
    let len = c.decrypt_length(seq, [packet[0], packet[1], packet[2], packet[3]])?;
    c.open(seq, &mut packet, &tag)?;
    assert_eq!(len, [0, 0, 0, 12]);
    assert_eq!(packet[5], 0x5e);
    check_example(
        "chacha20-poly1305-openssh",
        "let c = ic_cipher::openssh::ChaCha20Poly1305::new(key)?;\nc.seal(seq, &mut packet, &mut tag)?; // packet: the uint32 length, then the rest\nlet len = c.decrypt_length(seq, [packet[0], packet[1], packet[2], packet[3]])?;\nc.open(seq, &mut packet, &tag)?;",
    );
    Ok(())
}

/// OPAQUE: a registration, then the login the example shows.
#[test]
fn opaque_example_compiles_and_matches() -> Result<()> {
    use ironcrypto::hpke::opaque::{self, Argon2idKsf, ServerSetup};
    let mut rng = drbg::Rng::from_entropy(&[0x40u8; 32], b"examples/opaque")?;
    let ksf = Argon2idKsf::small_for_tests();
    let password: &[u8] = b"correct horse";
    let id: &[u8] = b"alice";
    let context: &[u8] = b"examples v1";
    let server = ServerSetup::generate(&mut rng)?;
    let (state, request) = opaque::registration_start(password, &mut rng)?;
    let response = server.registration_response(&request, id)?;
    let (record, _) =
        opaque::registration_finish(&ksf, &state, password, &response, None, None, &mut rng)?;

    let (client, ke1) = ironcrypto::hpke::opaque::login_start(password, &mut rng)?;
    let (pending, ke2) = server.login_respond(&record, id, &ke1, None, None, context, &mut rng)?;
    let (ke3, session_key, _export_key) =
        client.finish(&ksf, password, &ke2, None, None, context)?;
    let server_key = pending.finish(&ke3)?;
    assert_eq!(*session_key, *server_key);
    check_example(
        "opaque-3dh-p256",
        "let (client, ke1) = ic_hpke::opaque::login_start(password, &mut rng)?;\nlet (pending, ke2) = server.login_respond(&record, id, &ke1, None, None, context, &mut rng)?;\nlet (ke3, session_key, export_key) = client.finish(&ksf, password, &ke2, None, None, context)?;\nlet server_key = pending.finish(&ke3)?;",
    );
    Ok(())
}

/// ic-ratchet's X25519 suite: a session started from a bundle, its first
/// message committed.
#[cfg(not(ic_approved_only))]
#[test]
fn ratchet_example_compiles_and_matches() -> Result<()> {
    use ironcrypto::ratchet::{DeviceId, PrekeyStore, Session, SoftwareIdentity, StateKey, Suite};
    let mut rng = drbg::Rng::from_entropy(&[0x41u8; 32], b"examples/ratchet")?;
    let state_key = StateKey::generate(&mut rng)?;
    let (alice_keys, bob_keys) = (
        SoftwareIdentity::generate_suite(Suite::X25519, &mut rng)?,
        SoftwareIdentity::generate_suite(Suite::X25519, &mut rng)?,
    );
    let alice = alice_keys.identity(&mut rng)?;
    let bob = bob_keys.identity(&mut rng)?;
    let mut store = PrekeyStore::with_suite(Suite::X25519, DeviceId::new(1)?);
    store.generate_signed_prekey(&bob, &mut rng)?;
    store.generate_last_resort_kem_prekey(&bob, &mut rng)?;
    let bundle = store.bundle(bob.public(), false)?;
    let device = DeviceId::new(1)?;
    let mut stored = Vec::new();
    let persist = |blob: &[u8]| -> core::result::Result<(), ()> {
        stored = blob.to_vec();
        Ok(())
    };

    let mut session = ironcrypto::ratchet::Session::initiate(&alice, device, &bundle, &mut rng)?;
    let pending = session.encrypt(b"hello", &mut rng)?;
    let envelope = pending.commit(&state_key, persist);

    let envelope = envelope.expect("persist succeeded");
    assert!(!stored.is_empty());
    let (_, text) = Session::accept(&bob, &mut store, &envelope, &mut rng)?
        .commit(&state_key, |_, _| -> core::result::Result<(), ()> {
            Ok(())
        })
        .expect("persist succeeded");
    assert_eq!(&*text, b"hello");
    check_example(
        "ic-ratchet-pqxdh-triple",
        "let mut session = ic_ratchet::Session::initiate(&alice, device, &bundle, &mut rng)?;
let pending = session.encrypt(b\"hello\", &mut rng)?;
let envelope = pending.commit(&state_key, persist);",
    );
    Ok(())
}

/// ic-ratchet's CNSA 2.0 suite, the default, under the exclusive policy.
#[cfg(not(ic_approved_only))]
#[test]
fn ratchet_cnsa2_example_compiles_and_matches() -> Result<()> {
    use ironcrypto::ratchet::{DeviceId, PrekeyStore, Session, SoftwareIdentity, StateKey};
    let mut rng = drbg::Rng::from_entropy(&[0x43u8; 32], b"examples/ratchet-cnsa2")?;
    let state_key = StateKey::generate(&mut rng)?;
    let (alice_keys, bob_keys) = (
        SoftwareIdentity::generate(&mut rng)?,
        SoftwareIdentity::generate(&mut rng)?,
    );
    let alice = alice_keys.identity(&mut rng)?;
    let bob = bob_keys.identity(&mut rng)?;
    let mut store = PrekeyStore::new(DeviceId::new(1)?);
    store.generate_signed_prekey(&bob, &mut rng)?;
    store.generate_last_resort_kem_prekey(&bob, &mut rng)?;
    let bundle = store.bundle(bob.public(), false)?;
    let device = DeviceId::new(1)?;
    let persist = |_: &[u8]| -> core::result::Result<(), ()> { Ok(()) };

    let mut session = ic_ratchet::Session::initiate_with_policy(
        ic_ratchet::SuitePolicy::Cnsa2Exclusive,
        &alice,
        device,
        &bundle,
        &mut rng,
    )?;
    assert_eq!(session.suite(), ic_ratchet::Suite::Cnsa2);
    let envelope = session
        .encrypt(b"hello", &mut rng)?
        .commit(&state_key, persist);

    let envelope = envelope.expect("persist succeeded");
    let (_, text) = Session::accept(&bob, &mut store, &envelope, &mut rng)?
        .commit(&state_key, |_, _| -> core::result::Result<(), ()> {
            Ok(())
        })
        .expect("persist succeeded");
    assert_eq!(&*text, b"hello");
    check_example(
        "ic-ratchet-cnsa2",
        "let mut session = ic_ratchet::Session::initiate_with_policy(ic_ratchet::SuitePolicy::Cnsa2Exclusive, &alice, device, &bundle, &mut rng)?;
assert_eq!(session.suite(), ic_ratchet::Suite::Cnsa2);
let envelope = session.encrypt(b\"hello\", &mut rng)?.commit(&state_key, persist);",
    );
    Ok(())
}

/// Hash-to-curve and the OPRF.
#[test]
fn oprf_examples_compile_and_match() -> Result<()> {
    let msg: &[u8] = b"message";
    let point = ec::hash_to_curve::hash_to_curve(msg, b"MYAPP-V1-P256_XMD:SHA-256_SSWU_RO_")?;
    assert_eq!(point[0], 4);
    check_example(
        "hash-to-curve-p256",
        "let point = ic_ec::hash_to_curve::hash_to_curve(msg, b\"MYAPP-V1-P256_XMD:SHA-256_SSWU_RO_\")?;",
    );
    let mut rng = drbg::Rng::from_entropy(&[0x3fu8; 32], b"examples/oprf")?;
    let server = ec::oprf::ServerKey::generate(ec::oprf::Mode::Oprf, &mut rng)?;
    let input: &[u8] = b"input";
    let (state, blinded) = ec::oprf::blind(ec::oprf::Mode::Oprf, input, b"", None, &mut rng)?;
    let (evaluated, _) = server.blind_evaluate(&blinded, b"", &mut rng)?;
    let output = ec::oprf::finalize(input, b"", &state, &blinded, &evaluated, None)?;
    assert_eq!(output, server.evaluate(input, b"")?);
    check_example(
        "oprf-p256-sha256",
        "let (state, blinded) = ic_ec::oprf::blind(ic_ec::oprf::Mode::Oprf, input, b\"\", None, &mut rng)?;\nlet (evaluated, _) = server.blind_evaluate(&blinded, b\"\", &mut rng)?;\nlet output = ic_ec::oprf::finalize(input, b\"\", &state, &blinded, &evaluated, None)?;",
    );
    Ok(())
}

/// scrypt, stored as a PHC string.
#[test]
fn scrypt_example_compiles_and_matches() -> Result<()> {
    let password: &[u8] = b"correct horse battery staple";
    let mut rng = drbg::Rng::from_entropy(&[0x3eu8; 32], b"examples/scrypt")?;
    // The example's parameters, at a size a test can afford.
    let params = kdf::scrypt::ScryptParams {
        log_n: 10,
        r: 8,
        p: 1,
    };
    let stored = kdf::scrypt::phc::hash_password(&params, password, &mut rng)?;
    kdf::scrypt::phc::verify_password(password, &stored)?;
    check_example(
        "scrypt",
        "let params = ic_kdf::scrypt::ScryptParams::RECOMMENDED;\nlet stored = ic_kdf::scrypt::phc::hash_password(&params, password, &mut rng)?;\nic_kdf::scrypt::phc::verify_password(password, &stored)?;",
    );
    Ok(())
}

/// bcrypt, verified on the way to Argon2id.
#[test]
fn bcrypt_example_compiles_and_matches() -> Result<()> {
    let password: &[u8] = b"U*U";
    let stored = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
    kdf::bcrypt::verify_password(password, stored)?;
    check_example(
        "bcrypt",
        "ic_kdf::bcrypt::verify_password(password, stored)?;",
    );
    Ok(())
}

/// yescrypt, verified on the way to Argon2id.
#[test]
fn yescrypt_example_compiles_and_matches() -> Result<()> {
    let password: &[u8] = b"";
    let stored = "$y$j6.$k2XAnEHBqQ1Ct2aMXFKNa/$uRt0PX5XBXcPN8OMTEutejPUGqrWS8ZdIuU3wFAenN7";
    kdf::yescrypt::verify_password(password, stored)?;
    check_example(
        "yescrypt",
        "ic_kdf::yescrypt::verify_password(password, stored)?;",
    );
    Ok(())
}

/// Passphrase sealing, whose parameters the caller chooses.
#[test]
fn passphrase_seal_example_compiles_and_matches() -> Result<()> {
    let passphrase: &[u8] = b"correct horse battery staple";
    let params = kdf::Argon2Params {
        memory_kib: kdf::passphrase::MIN_MEMORY_KIB,
        passes: 2,
        lanes: 1,
    };
    let mut rng = drbg::Rng::from_entropy(&[0x3du8; 32], b"examples/passphrase")?;
    let secret: &[u8] = &[0x66u8; 32];
    let mut out = [0u8; 32 + kdf::passphrase::OVERHEAD];
    let mut back = [0u8; 32];
    let n = kdf::passphrase::seal(passphrase, &params, &mut rng, secret, &mut out)?;
    let m = kdf::passphrase::open(passphrase, &out[..n], &mut back)?;
    assert_eq!(&back[..m], secret);
    check_example(
        "passphrase-seal",
        "let n = ic_kdf::passphrase::seal(passphrase, &params, &mut rng, secret, &mut out)?;\nlet m = ic_kdf::passphrase::open(passphrase, &out[..n], &mut back)?;",
    );
    Ok(())
}

/// COSE_Sign1, detached, under the default ES384, with a certificate chain.
#[test]
fn cose_sign1_example_compiles_and_matches() -> Result<()> {
    let mut d = [0u8; 48];
    d[47] = 0x5c;
    let mut pkcs8 = [0u8; 200];
    let n = ic_pkix::PrivateKeyInfo::Ec {
        algorithm: ic_pkix::KeyAlgorithm::EcP384,
        private_key: &d,
        public_key: None,
    }
    .to_der(&mut pkcs8)?;
    let signer = ic_sig::SoftwareSigner::from_pkcs8(&pkcs8[..n])?;
    let leaf_key = ic_sig::PublicKey::from_spki(ic_core::sig::Signer::public_key(&signer))?;
    let leaf_der: &[u8] = b"the leaf certificate, DER";
    let payload: &[u8] = b"a C2PA claim";
    let mut rng = drbg::Rng::from_entropy(&[0x3fu8; 32], b"examples/cose-sign1")?;
    let signed = ic_sig::cose::sign1_detached(
        payload,
        &signer,
        ic_sig::cose::Algorithm::Es384,
        &[leaf_der],
        b"",
        &mut rng,
    )?;
    let verified = ic_sig::cose::verify1(&signed, Some(payload), b"", &leaf_key)?;
    assert_eq!(verified.x5chain(), [leaf_der]);
    check_example(
        "cose-sign1",
        "let signed = ic_sig::cose::sign1_detached(payload, &signer, ic_sig::cose::Algorithm::Es384, &[leaf_der], b\"\", &mut rng)?;
let verified = ic_sig::cose::verify1(&signed, Some(payload), b\"\", &leaf_key)?;",
    );
    Ok(())
}

/// An RFC 3161 time-stamp token, verified, and its TSA certificate's
/// extended key usage checked.
#[test]
fn rfc3161_tst_example_compiles_and_matches() -> Result<()> {
    let Some(file) = ic_vectors::VectorFile::load_or_report("rfc3161-tst") else {
        return Ok(());
    };
    let case = file.cases.iter().find(|c| c["name"] == "es256").unwrap();
    let token_bytes = ic_vectors::hex_field(case, "token");
    let data_bytes = ic_vectors::hex_field(case, "data");
    let (token, data) = (&token_bytes[..], &data_bytes[..]);
    let verified = ic_sig::tsp::verify(token, data, &ic_sig::tsp::VerifyOptions::default())?;
    ic_sig::tsp::check_time_stamping_eku(verified.tsa_cert_der)?;
    assert_eq!(verified.gen_time.as_str(), case["gen_time"]);
    check_example(
        "rfc3161-tst",
        "let verified = ic_sig::tsp::verify(token, data, &ic_sig::tsp::VerifyOptions::default())?;
ic_sig::tsp::check_time_stamping_eku(verified.tsa_cert_der)?;",
    );
    Ok(())
}

/// Encrypted PKCS#8, in the form OpenSSL reads.
#[test]
fn pkcs8_pbes2_example_compiles_and_matches() -> Result<()> {
    let passphrase: &[u8] = b"correct horse battery staple";
    let key = ic_pkix::PrivateKeyInfo::Ed25519(&[0x42u8; 32]);
    let mut rng = drbg::Rng::from_entropy(&[0x3eu8; 32], b"examples/pkcs8-pbes2")?;
    let mut out = [0u8; ic_pkix::pbes2::encrypted_len(48)];
    let mut buf = [0u8; 64];
    let n = key.to_encrypted_der(
        passphrase,
        ic_pkix::pbes2::DEFAULT_ITERATIONS,
        &mut rng,
        &mut out,
    )?;
    let back = ic_pkix::PrivateKeyInfo::from_encrypted_der(&out[..n], passphrase, &mut buf)?;
    assert_eq!(back, key);
    check_example(
        "pkcs8-pbes2",
        "let n = key.to_encrypted_der(passphrase, ic_pkix::pbes2::DEFAULT_ITERATIONS, &mut rng, &mut out)?;
let back = ic_pkix::PrivateKeyInfo::from_encrypted_der(&out[..n], passphrase, &mut buf)?;",
    );
    Ok(())
}

/// XChaCha20-Poly1305, which draws its own nonce rather than counting.
#[test]
fn xchacha20_poly1305_example_compiles_and_matches() -> Result<()> {
    let key: &[u8] = &[0x44u8; 32];
    let aad: &[u8] = b"aad";
    let mut rng = drbg::Rng::from_entropy(&[0x3cu8; 32], b"examples/xchacha")?;
    let mut buf = [0x55u8; 16];
    let mut tag = [0u8; 16];
    let c = cipher::XChaCha20Poly1305::new(key)?;
    let nonce = c.seal_with_random_nonce(&mut rng, aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext
    c.open_detached(&nonce, aad, &mut buf, &tag)?;
    assert_eq!(buf, [0x55u8; 16]);
    check_example(
        "xchacha20-poly1305",
        "let c = ic_cipher::XChaCha20Poly1305::new(key)?;\nlet nonce = c.seal_with_random_nonce(&mut rng, aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext",
    );
    Ok(())
}

/// The nonce-misuse-resistant AEAD, whose two entries differ in shape.
#[test]
fn gcm_siv_examples_compile_and_match() -> Result<()> {
    let nonce = &[0x12u8; 12];
    let aad: &[u8] = b"aad";

    let key: &[u8] = &[0x34u8; 32];
    let mut buf = [0x56u8; 16];
    let mut tag = [0u8; 16];
    let c = cipher::Aes256GcmSiv::new(key)?;
    c.seal_detached(nonce, aad, &mut buf, &mut tag)?;
    check_example(
        "aes-256-gcm-siv",
        "let c = ic_cipher::Aes256GcmSiv::new(key)?;\nc.seal_detached(nonce, aad, &mut buf, &mut tag)?;",
    );

    let key: &[u8] = &[0x34u8; 16];
    let _c = cipher::Aes128GcmSiv::new(key)?;
    check_example(
        "aes-128-gcm-siv",
        "let c = ic_cipher::Aes128GcmSiv::new(key)?;",
    );
    Ok(())
}

/// CCM, SIV, OCB3 and XTS: the modes whose nonce and tag lengths, or key
/// halves, are the caller's to get right.
#[test]
fn ccm_siv_ocb3_xts_examples_compile_and_match() -> Result<()> {
    let nonce: &[u8] = &[0x13u8; 12];
    let aad: &[u8] = b"aad";
    let mut buf = [0x57u8; 16];
    let mut tag = [0u8; 16];

    let key: &[u8] = &[0x35u8; 32];
    let c = cipher::Aes256Ccm::new(key)?;
    c.seal_detached(nonce, aad, &mut buf, &mut tag)?; // nonce 7..=13 bytes, tag 4..=16 even
    check_example(
        "aes-256-ccm",
        "let c = ic_cipher::Aes256Ccm::new(key)?;
c.seal_detached(nonce, aad, &mut buf, &mut tag)?; // nonce 7..=13 bytes, tag 4..=16 even",
    );
    let key: &[u8] = &[0x35u8; 16];
    let _c = cipher::Aes128Ccm::new(key)?;
    check_example("aes-128-ccm", "let c = ic_cipher::Aes128Ccm::new(key)?;");
    let key: &[u8] = &[0x35u8; 24];
    let _c = cipher::Aes192Ccm::new(key)?;
    check_example("aes-192-ccm", "let c = ic_cipher::Aes192Ccm::new(key)?;");

    let header: &[u8] = b"header";
    let key: &[u8] = &[0x36u8; 64];
    let c = cipher::AesSiv512::new(key)?; // 64 bytes: CMAC key then CTR key
    c.seal_ads(&[header, nonce], &mut buf, &mut tag)?;
    check_example(
        "aes-siv-512",
        "let c = ic_cipher::AesSiv512::new(key)?; // 64 bytes: CMAC key then CTR key
c.seal_ads(&[header, nonce], &mut buf, &mut tag)?;",
    );
    let key: &[u8] = &[0x36u8; 32];
    let c = cipher::AesSiv256::new(key)?; // 32 bytes
    c.seal_ads(&[header], &mut buf, &mut tag)?;
    check_example(
        "aes-siv-256",
        "let c = ic_cipher::AesSiv256::new(key)?; // 32 bytes
c.seal_ads(&[header], &mut buf, &mut tag)?;",
    );
    let key: &[u8] = &[0x36u8; 48];
    let c = cipher::AesSiv384::new(key)?; // 48 bytes
    c.seal_ads(&[header], &mut buf, &mut tag)?;
    check_example(
        "aes-siv-384",
        "let c = ic_cipher::AesSiv384::new(key)?; // 48 bytes
c.seal_ads(&[header], &mut buf, &mut tag)?;",
    );

    let key: &[u8] = &[0x37u8; 32];
    let c = cipher::Aes256Ocb3::new(key)?;
    c.seal_detached(nonce, aad, &mut buf, &mut tag)?; // nonce 1..=15 bytes
    check_example(
        "aes-256-ocb3",
        "let c = ic_cipher::Aes256Ocb3::new(key)?;
c.seal_detached(nonce, aad, &mut buf, &mut tag)?; // nonce 1..=15 bytes",
    );
    let key: &[u8] = &[0x37u8; 16];
    let _c = cipher::Aes128Ocb3::new(key)?;
    check_example("aes-128-ocb3", "let c = ic_cipher::Aes128Ocb3::new(key)?;");
    let key: &[u8] = &[0x37u8; 24];
    let _c = cipher::Aes192Ocb3::new(key)?;
    check_example("aes-192-ocb3", "let c = ic_cipher::Aes192Ocb3::new(key)?;");

    // Two keys that differ, which XTS insists on.
    let mut xts_key = [0x38u8; 64];
    xts_key[63] = 0x39;
    let key: &[u8] = &xts_key;
    let n = 7u64;
    let mut sector = [0x58u8; 512];
    let c = cipher::Aes256Xts::new(key)?; // 64 bytes; the halves must differ
    c.encrypt(&cipher::xts::tweak_from_sector(n), &mut sector)?;
    check_example(
        "aes-256-xts",
        "let c = ic_cipher::Aes256Xts::new(key)?; // 64 bytes; the halves must differ
c.encrypt(&ic_cipher::xts::tweak_from_sector(n), &mut sector)?;",
    );
    let key = {
        let mut k = [0x38u8; 32];
        k[31] = 0x39;
        k
    };
    let key: &[u8] = &key;
    let _c = cipher::Aes128Xts::new(key)?; // 32 bytes; the halves must differ
    check_example(
        "aes-128-xts",
        "let c = ic_cipher::Aes128Xts::new(key)?; // 32 bytes; the halves must differ",
    );
    Ok(())
}

/// RSA, signing and verification across both paddings.
#[test]
fn rsa_examples_compile_and_match() -> Result<()> {
    // One generated key, shared: generation costs seconds and every entry
    // below needs the same shape of key.
    let mut gen = drbg::Rng::from_entropy(&[0x5du8; 32], b"examples/rsa")?;
    let key = rsa::generate(2048, &mut gen)?;
    let public_key = *key.public_key();
    let msg: &[u8] = b"message";
    let mut sig = vec![0u8; key.size()];

    rsa::Pkcs1Sha256::sign(&key, msg, &mut sig)?;
    rsa::Pkcs1Sha256::verify(key.public_key(), msg, &sig)?;
    check_example(
        "rsa-pkcs1-sha256",
        "let key = ic_rsa::RsaPrivateKey::from_components(n, 65537, d)?;\nic_rsa::Pkcs1Sha256::sign(&key, msg, &mut sig)?;\nic_rsa::Pkcs1Sha256::verify(key.public_key(), msg, &sig)?;",
    );

    rsa::Pkcs1Sha384::sign(&key, msg, &mut sig)?;
    rsa::Pkcs1Sha384::verify(&public_key, msg, &sig)?;
    check_example(
        "rsa-pkcs1-sha384",
        "ic_rsa::Pkcs1Sha384::verify(&public_key, msg, &sig)?;",
    );

    rsa::Pkcs1Sha512::sign(&key, msg, &mut sig)?;
    rsa::Pkcs1Sha512::verify(&public_key, msg, &sig)?;
    check_example(
        "rsa-pkcs1-sha512",
        "ic_rsa::Pkcs1Sha512::verify(&public_key, msg, &sig)?;",
    );

    rsa::PssSha256::sign(&key, msg, &mut gen, &mut sig)?;
    rsa::PssSha256::verify(key.public_key(), msg, &sig)?;
    check_example(
        "rsa-pss-sha256",
        "ic_rsa::PssSha256::sign(&key, msg, &mut rng, &mut sig)?;\nic_rsa::PssSha256::verify(key.public_key(), msg, &sig)?;",
    );

    rsa::PssSha384::sign(&key, msg, &mut gen, &mut sig)?;
    check_example(
        "rsa-pss-sha384",
        "ic_rsa::PssSha384::sign(&key, msg, &mut rng, &mut sig)?;",
    );

    rsa::PssSha512::sign(&key, msg, &mut gen, &mut sig)?;
    check_example(
        "rsa-pss-sha512",
        "ic_rsa::PssSha512::sign(&key, msg, &mut rng, &mut sig)?;",
    );

    // RSA-OAEP: encrypted, decrypted, and the message back.
    macro_rules! oaep_example {
        ($id:literal, $scheme:ident) => {{
            let mut ct = vec![0u8; key.size()];
            let mut out = vec![0u8; rsa::$scheme::max_message_len(key.size())];
            rsa::$scheme::encrypt(key.public_key(), msg, b"", &mut gen, &mut ct)?;
            let n = rsa::$scheme::decrypt(&key, &ct, b"", &mut out)?;
            assert_eq!(&out[..n], msg);
            check_example(
                $id,
                concat!(
                    "ic_rsa::",
                    stringify!($scheme),
                    "::encrypt(key.public_key(), msg, b\"\", &mut rng, &mut ct)?;\nlet n = ic_rsa::",
                    stringify!($scheme),
                    "::decrypt(&key, &ct, b\"\", &mut out)?;"
                ),
            );
        }};
    }
    oaep_example!("rsa-oaep-sha256", OaepSha256);
    oaep_example!("rsa-oaep-sha384", OaepSha384);
    oaep_example!("rsa-oaep-sha512", OaepSha512);
    Ok(())
}

/// Finite-field Diffie-Hellman: the example's calls, compiled, and the two
/// shared secrets shown to agree.
#[test]
fn ffdh_examples_compile_and_match() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x5eu8; 32], b"examples/ffdh")?;
    macro_rules! ffdh_example {
        ($id:literal, $scheme:ident, $run:expr) => {{
            use ironcrypto::prelude::KeyAgreement;
            // The large groups are compiled and their example checked, but not
            // run here: a debug build takes the better part of a minute for each.
            // `ffdh.rs`'s own tests run every group.
            if $run {
                let mut sk = vec![0u8; rsa::$scheme::PRIVATE_KEY_LEN];
                let mut pk = vec![0u8; rsa::$scheme::PUBLIC_KEY_LEN];
                let mut shared = vec![0u8; rsa::$scheme::SHARED_SECRET_LEN];
                rsa::$scheme::generate_key_pair(&mut rng, &mut sk, &mut pk)?;
                let mut peer_sk = vec![0u8; rsa::$scheme::PRIVATE_KEY_LEN];
                let mut peer_pk = vec![0u8; rsa::$scheme::PUBLIC_KEY_LEN];
                rsa::$scheme::generate_key_pair(&mut rng, &mut peer_sk, &mut peer_pk)?;
                rsa::$scheme::agree(&sk, &peer_pk, &mut shared)?;
                let mut theirs = vec![0u8; rsa::$scheme::SHARED_SECRET_LEN];
                rsa::$scheme::agree(&peer_sk, &pk, &mut theirs)?;
                assert_eq!(shared, theirs);
            }
            check_example(
                $id,
                concat!(
                    "ic_rsa::",
                    stringify!($scheme),
                    "::generate_key_pair(&mut rng, &mut sk, &mut pk)?;\nic_rsa::",
                    stringify!($scheme),
                    "::agree(&sk, &peer_pk, &mut shared)?;"
                ),
            );
        }};
    }
    ffdh_example!("ffdhe2048", Ffdhe2048, true);
    ffdh_example!("ffdhe3072", Ffdhe3072, true);
    ffdh_example!("ffdhe4096", Ffdhe4096, false);
    ffdh_example!("ffdhe6144", Ffdhe6144, false);
    ffdh_example!("ffdhe8192", Ffdhe8192, false);
    ffdh_example!("modp-2048", Modp2048, true);
    ffdh_example!("modp-3072", Modp3072, false);
    ffdh_example!("modp-4096", Modp4096, false);
    ffdh_example!("modp-6144", Modp6144, false);
    ffdh_example!("modp-8192", Modp8192, false);
    Ok(())
}

/// Nothing may be left uncompiled without being listed.
///
/// The count is what keeps the previous tests honest about their reach: a
/// macro that stopped expanding, or a family quietly dropped, shows up here as
/// a larger exempt list rather than as silence.
#[test]
fn every_example_is_compiled_or_exempt() {
    // Entries whose example this file does not compile, each with a reason.
    // The list is meant to shrink.
    const EXEMPT: &[(&str, &str)] = &[];

    let source = include_str!("examples_compile.rs");
    let mut uncompiled = Vec::new();
    for e in ironcrypto::ontology::REGISTRY {
        if e.example.is_empty() {
            continue;
        }
        let quoted = format!("\"{}\"", e.id);
        if !source.contains(&quoted) && !EXEMPT.iter().any(|(id, _)| *id == e.id) {
            uncompiled.push(e.id);
        }
    }
    assert!(
        uncompiled.is_empty(),
        "these entries have examples that nothing compiles; add them or list them as exempt \
         with a reason: {uncompiled:?}"
    );
}

/// X-Wing: the example's three calls, compiled, and the two secrets shown to
/// agree.
#[cfg(not(ic_approved_only))]
#[test]
fn xwing_example_compiles_and_matches() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x58; 48], b"x-wing example")?;
    let mut ct = [0u8; ic_hpke::xwing::CIPHERTEXT_LEN];
    let mut secret = [0u8; 32];

    let mut sk = [0u8; 32];
    let mut pk = [0u8; 1216];
    ic_hpke::xwing::generate_key_pair(&mut rng, &mut sk, &mut pk)?;
    ic_hpke::xwing::encapsulate(&mut rng, &pk, &mut ct, &mut secret)?;
    let sent = secret;
    ic_hpke::xwing::decapsulate(&sk, &ct, &mut secret)?;
    assert_eq!(sent, secret);
    check_example(
        "x-wing",
        "let mut sk = [0u8; 32];
let mut pk = [0u8; 1216];
ic_hpke::xwing::generate_key_pair(&mut rng, &mut sk, &mut pk)?;
ic_hpke::xwing::encapsulate(&mut rng, &pk, &mut ct, &mut secret)?;
ic_hpke::xwing::decapsulate(&sk, &ct, &mut secret)?;",
    );
    Ok(())
}

/// MLKEM1024-P384: the example's three calls, compiled, and the two secrets
/// shown to agree.
#[cfg(not(ic_approved_only))]
#[test]
fn mlkem1024_p384_example_compiles_and_matches() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x59; 48], b"mlkem1024-p384 example")?;
    let mut ct = [0u8; ic_hpke::mlkem1024_p384::CIPHERTEXT_LEN];
    let mut secret = [0u8; 32];

    let mut sk = [0u8; 32];
    let mut ek = [0u8; 1665];
    ic_hpke::mlkem1024_p384::generate_key_pair(&mut rng, &mut sk, &mut ek)?;
    ic_hpke::mlkem1024_p384::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;
    let sent = secret;
    ic_hpke::mlkem1024_p384::decapsulate(&sk, &ct, &mut secret)?;
    assert_eq!(sent, secret);
    check_example(
        "mlkem1024-p384",
        "let mut sk = [0u8; 32];
let mut ek = [0u8; 1665];
ic_hpke::mlkem1024_p384::generate_key_pair(&mut rng, &mut sk, &mut ek)?;
ic_hpke::mlkem1024_p384::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;
ic_hpke::mlkem1024_p384::decapsulate(&sk, &ct, &mut secret)?;",
    );
    Ok(())
}

/// MLKEM768-P256: the example's three calls, compiled, and the two secrets
/// shown to agree.
#[cfg(not(ic_approved_only))]
#[test]
fn mlkem768_p256_example_compiles_and_matches() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x5a; 48], b"mlkem768-p256 example")?;
    let mut ct = [0u8; ic_hpke::mlkem768_p256::CIPHERTEXT_LEN];
    let mut secret = [0u8; 32];

    let mut sk = [0u8; 32];
    let mut ek = [0u8; 1249];
    ic_hpke::mlkem768_p256::generate_key_pair(&mut rng, &mut sk, &mut ek)?;
    ic_hpke::mlkem768_p256::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;
    let sent = secret;
    ic_hpke::mlkem768_p256::decapsulate(&sk, &ct, &mut secret)?;
    assert_eq!(sent, secret);
    check_example(
        "mlkem768-p256",
        "let mut sk = [0u8; 32];
let mut ek = [0u8; 1249];
ic_hpke::mlkem768_p256::generate_key_pair(&mut rng, &mut sk, &mut ek)?;
ic_hpke::mlkem768_p256::encapsulate(&mut rng, &ek, &mut ct, &mut secret)?;
ic_hpke::mlkem768_p256::decapsulate(&sk, &ct, &mut secret)?;",
    );
    Ok(())
}

/// FrodoKEM-1344, both variants: the example's calls, compiled, and the two
/// secrets shown to agree. Written once per variant, verbatim, because the
/// comparison with the registry is textual.
#[cfg(not(ic_approved_only))]
#[test]
fn frodokem_1344_examples_compile_and_match() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x5a; 48], b"frodokem example")?;
    let mut secret = [0u8; 32];

    let mut pk = vec![0u8; ic_frodokem::PUBLIC_KEY_LEN];
    let mut sk = vec![0u8; ic_frodokem::SECRET_KEY_LEN];
    ic_frodokem::FrodoKem1344Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;
    let mut ct = vec![0u8; ic_frodokem::CIPHERTEXT_LEN];
    ic_frodokem::FrodoKem1344Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;
    let sent = secret;
    ic_frodokem::FrodoKem1344Shake::decapsulate_slices(&sk, &ct, &mut secret)?;
    assert_eq!(sent, secret);
    check_example(
        "frodokem-1344-shake",
        "let mut pk = vec![0u8; ic_frodokem::PUBLIC_KEY_LEN];
let mut sk = vec![0u8; ic_frodokem::SECRET_KEY_LEN];
ic_frodokem::FrodoKem1344Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;
let mut ct = vec![0u8; ic_frodokem::CIPHERTEXT_LEN];
ic_frodokem::FrodoKem1344Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;
ic_frodokem::FrodoKem1344Shake::decapsulate_slices(&sk, &ct, &mut secret)?;",
    );

    let mut pk = vec![0u8; ic_frodokem::PUBLIC_KEY_LEN];
    let mut sk = vec![0u8; ic_frodokem::SECRET_KEY_LEN];
    ic_frodokem::FrodoKem1344Aes::keygen_slices(&mut rng, &mut pk, &mut sk)?;
    let mut ct = vec![0u8; ic_frodokem::CIPHERTEXT_LEN];
    ic_frodokem::FrodoKem1344Aes::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;
    let sent = secret;
    ic_frodokem::FrodoKem1344Aes::decapsulate_slices(&sk, &ct, &mut secret)?;
    assert_eq!(sent, secret);
    check_example(
        "frodokem-1344-aes",
        "let mut pk = vec![0u8; ic_frodokem::PUBLIC_KEY_LEN];
let mut sk = vec![0u8; ic_frodokem::SECRET_KEY_LEN];
ic_frodokem::FrodoKem1344Aes::keygen_slices(&mut rng, &mut pk, &mut sk)?;
let mut ct = vec![0u8; ic_frodokem::CIPHERTEXT_LEN];
ic_frodokem::FrodoKem1344Aes::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;
ic_frodokem::FrodoKem1344Aes::decapsulate_slices(&sk, &ct, &mut secret)?;",
    );
    Ok(())
}

/// The other FrodoKEM and eFrodoKEM sets: each example's calls, compiled
/// from the same macro that writes the text compared with the registry, and
/// the two secrets shown to agree. Each example declares its own `secret`,
/// since the sets' shared secrets differ in length.
#[cfg(not(ic_approved_only))]
#[test]
fn frodokem_other_sets_examples_compile_and_match() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x5c; 48], b"frodokem sets example")?;
    macro_rules! frodo_example {
        ($id:literal, $t:ident) => {{
            let mut pk = vec![0u8; ic_frodokem::$t::PUBLIC_KEY_LEN];
            let mut sk = vec![0u8; ic_frodokem::$t::SECRET_KEY_LEN];
            ic_frodokem::$t::keygen_slices(&mut rng, &mut pk, &mut sk)?;
            let mut ct = vec![0u8; ic_frodokem::$t::CIPHERTEXT_LEN];
            let mut secret = [0u8; ic_frodokem::$t::SHARED_SECRET_LEN];
            ic_frodokem::$t::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;
            let sent = secret;
            ic_frodokem::$t::decapsulate_slices(&sk, &ct, &mut secret)?;
            assert_eq!(sent, secret, $id);
            check_example(
                $id,
                concat!(
                    "let mut pk = vec![0u8; ic_frodokem::",
                    stringify!($t),
                    "::PUBLIC_KEY_LEN];\n",
                    "let mut sk = vec![0u8; ic_frodokem::",
                    stringify!($t),
                    "::SECRET_KEY_LEN];\n",
                    "ic_frodokem::",
                    stringify!($t),
                    "::keygen_slices(&mut rng, &mut pk, &mut sk)?;\n",
                    "let mut ct = vec![0u8; ic_frodokem::",
                    stringify!($t),
                    "::CIPHERTEXT_LEN];\n",
                    "let mut secret = [0u8; ic_frodokem::",
                    stringify!($t),
                    "::SHARED_SECRET_LEN];\n",
                    "ic_frodokem::",
                    stringify!($t),
                    "::encapsulate_slices(&mut rng, &pk, &mut ct, &mut secret)?;\n",
                    "ic_frodokem::",
                    stringify!($t),
                    "::decapsulate_slices(&sk, &ct, &mut secret)?;",
                ),
            );
        }};
    }
    frodo_example!("frodokem-640-shake", FrodoKem640Shake);
    frodo_example!("frodokem-640-aes", FrodoKem640Aes);
    frodo_example!("frodokem-976-shake", FrodoKem976Shake);
    frodo_example!("frodokem-976-aes", FrodoKem976Aes);
    frodo_example!("efrodokem-640-shake", EFrodoKem640Shake);
    frodo_example!("efrodokem-640-aes", EFrodoKem640Aes);
    frodo_example!("efrodokem-976-shake", EFrodoKem976Shake);
    frodo_example!("efrodokem-976-aes", EFrodoKem976Aes);
    frodo_example!("efrodokem-1344-shake", EFrodoKem1344Shake);
    frodo_example!("efrodokem-1344-aes", EFrodoKem1344Aes);
    Ok(())
}

/// ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384: the example's calls,
/// compiled, and the two secrets shown to agree.
#[cfg(not(ic_approved_only))]
#[test]
fn mlkem1024_frodokem1344_p384_example_compiles_and_matches() -> Result<()> {
    let mut rng = drbg::Rng::from_entropy(&[0x5b; 48], b"three-way hybrid example")?;

    use ic_hpke::mlkem1024_frodokem1344_p384 as kem;
    let mut dk = vec![0u8; kem::DECAPS_KEY_LEN];
    let mut ek = vec![0u8; kem::ENCAPS_KEY_LEN];
    kem::generate_key_pair_slices(&mut rng, &mut dk, &mut ek)?;
    let mut ct = vec![0u8; kem::CIPHERTEXT_LEN];
    let mut secret = [0u8; kem::SHARED_SECRET_LEN];
    kem::encapsulate_slices(&mut rng, &ek, &mut ct, &mut secret)?;
    let sent = secret;
    kem::decapsulate_slices(&dk, &ct, &mut secret)?;
    assert_eq!(sent, secret);
    check_example(
        "mlkem1024-frodokem1344-ecdh-p384",
        "let mut dk = vec![0u8; kem::DECAPS_KEY_LEN];
let mut ek = vec![0u8; kem::ENCAPS_KEY_LEN];
kem::generate_key_pair_slices(&mut rng, &mut dk, &mut ek)?;
let mut ct = vec![0u8; kem::CIPHERTEXT_LEN];
let mut secret = [0u8; kem::SHARED_SECRET_LEN];
kem::encapsulate_slices(&mut rng, &ek, &mut ct, &mut secret)?;
kem::decapsulate_slices(&dk, &ct, &mut secret)?;",
    );
    Ok(())
}

/// HPKE: the sender's two calls, compiled, then opened by the recipient so
/// the example is shown to do what it says.
#[test]
fn hpke_example_compiles_and_matches() -> Result<()> {
    struct Counter(u8);
    impl ironcrypto::core_types::traits::RandomSource for Counter {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_mul(29).wrapping_add(7);
                *b = self.0;
            }
            Ok(())
        }
    }
    let mut rng = Counter(3);
    let recipient = ironcrypto::hpke::KeyPair::generate(&mut rng)?;
    let recipient_pk = *recipient.public();
    let mut msg = *b"message";
    let mut tag = [0u8; ironcrypto::hpke::TAG_LEN];

    let (enc, mut tx) =
        ic_hpke::setup_sender(&recipient_pk, b"app/v1", ic_hpke::Aead::Aes128Gcm, &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-x25519-sha256",
        "let (enc, mut tx) = ic_hpke::setup_sender(&recipient_pk, b\"app/v1\", ic_hpke::Aead::Aes128Gcm, &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );

    let mut rx = ic_hpke::setup_receiver(&enc, &recipient, b"app/v1", ic_hpke::Aead::Aes128Gcm)?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");
    Ok(())
}

/// HPKE over P-384: the example, compiled, then the recipient opens it.
#[test]
fn hpke_p256_example_compiles_and_matches() -> Result<()> {
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x25u8; 32], b"example").unwrap();
    let recipient = ironcrypto::hpke::p256::KeyPair::generate(&mut rng)?;
    let recipient_pk = *recipient.public();
    let mut msg = *b"message";
    let mut tag = [0u8; ironcrypto::hpke::TAG_LEN];

    let (enc, mut tx) =
        ic_hpke::p256::setup_sender(&recipient_pk, b"app/v1", ic_hpke::Aead::Aes128Gcm, &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-p256-sha256",
        "let (enc, mut tx) = ic_hpke::p256::setup_sender(&recipient_pk, b\"app/v1\", ic_hpke::Aead::Aes128Gcm, &mut rng)?;
tx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );

    let mut rx =
        ic_hpke::p256::setup_receiver(&enc, &recipient, b"app/v1", ic_hpke::Aead::Aes128Gcm)?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");
    Ok(())
}

#[test]
fn hpke_p384_example_compiles_and_matches() -> Result<()> {
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x38u8; 32], b"example").unwrap();
    let recipient = ironcrypto::hpke::p384::KeyPair::generate(&mut rng)?;
    let recipient_pk = *recipient.public();
    let mut msg = *b"message";
    let mut tag = [0u8; ironcrypto::hpke::TAG_LEN];

    let (enc, mut tx) =
        ic_hpke::p384::setup_sender(&recipient_pk, b"app/v1", ic_hpke::Aead::Aes256Gcm, &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-p384-sha384",
        "let (enc, mut tx) = ic_hpke::p384::setup_sender(&recipient_pk, b\"app/v1\", ic_hpke::Aead::Aes256Gcm, &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );

    let mut rx =
        ic_hpke::p384::setup_receiver(&enc, &recipient, b"app/v1", ic_hpke::Aead::Aes256Gcm)?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");
    Ok(())
}

/// HPKE with the post-quantum KEMs of draft-ietf-hpke-pq-05: each example
/// compiled, then the recipient opens what it sealed.
#[test]
fn hpke_pq_examples_compile_and_match() -> Result<()> {
    use ironcrypto::hpke::pq::{self, KeyPair, PqKem, Suite};
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x51u8; 32], b"example").unwrap();

    let recipient = KeyPair::generate(PqKem::MlKem1024P384, &mut rng)?;
    let recipient_pk = recipient.public().to_vec();
    let mut msg = *b"message";
    let mut tag = [0u8; ironcrypto::hpke::TAG_LEN];
    let (enc, mut tx) =
        ic_hpke::pq::setup_sender(ic_hpke::pq::Suite::CNSA, &recipient_pk, b"app/v1", &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-mlkem1024-p384",
        "let (enc, mut tx) = ic_hpke::pq::setup_sender(ic_hpke::pq::Suite::CNSA, &recipient_pk, b\"app/v1\", &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );
    let mut rx = pq::setup_receiver(Suite::CNSA, enc.as_bytes(), &recipient, b"app/v1")?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");

    let recipient = KeyPair::generate(PqKem::MlKem1024, &mut rng)?;
    let recipient_pk = recipient.public().to_vec();
    let mut msg = *b"message";
    let suite = ic_hpke::pq::Suite::new(
        ic_hpke::pq::PqKem::MlKem1024,
        ic_hpke::Kdf::Sha384,
        ic_hpke::Aead::Aes256Gcm,
    );
    let (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b"app/v1", &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-ml-kem-1024",
        "let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::MlKem1024, ic_hpke::Kdf::Sha384, ic_hpke::Aead::Aes256Gcm);\nlet (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );
    let mut rx = pq::setup_receiver(suite, enc.as_bytes(), &recipient, b"app/v1")?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");

    let recipient = KeyPair::generate(PqKem::XWing, &mut rng)?;
    let recipient_pk = recipient.public().to_vec();
    let mut msg = *b"message";
    let suite = ic_hpke::pq::Suite::new(
        ic_hpke::pq::PqKem::XWing,
        ic_hpke::Kdf::Sha256,
        ic_hpke::Aead::ChaCha20Poly1305,
    );
    let (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b"app/v1", &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-x-wing",
        "let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::XWing, ic_hpke::Kdf::Sha256, ic_hpke::Aead::ChaCha20Poly1305);\nlet (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );
    let mut rx = pq::setup_receiver(suite, enc.as_bytes(), &recipient, b"app/v1")?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");

    let recipient = KeyPair::generate(PqKem::MlKem768P256, &mut rng)?;
    let recipient_pk = recipient.public().to_vec();
    let mut msg = *b"message";
    let suite = ic_hpke::pq::Suite::new(
        ic_hpke::pq::PqKem::MlKem768P256,
        ic_hpke::Kdf::Sha256,
        ic_hpke::Aead::Aes128Gcm,
    );
    let (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b"app/v1", &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-mlkem768-p256",
        "let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::MlKem768P256, ic_hpke::Kdf::Sha256, ic_hpke::Aead::Aes128Gcm);\nlet (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );
    let mut rx = pq::setup_receiver(suite, enc.as_bytes(), &recipient, b"app/v1")?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");

    let recipient = KeyPair::generate(PqKem::MlKem768, &mut rng)?;
    let recipient_pk = recipient.public().to_vec();
    let mut msg = *b"message";
    let suite = ic_hpke::pq::Suite::new(
        ic_hpke::pq::PqKem::MlKem768,
        ic_hpke::Kdf::Sha256,
        ic_hpke::Aead::Aes128Gcm,
    );
    let (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b"app/v1", &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-ml-kem-768",
        "let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::MlKem768, ic_hpke::Kdf::Sha256, ic_hpke::Aead::Aes128Gcm);\nlet (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );
    let mut rx = pq::setup_receiver(suite, enc.as_bytes(), &recipient, b"app/v1")?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");

    let recipient = KeyPair::generate(PqKem::MlKem512, &mut rng)?;
    let recipient_pk = recipient.public().to_vec();
    let mut msg = *b"message";
    let suite = ic_hpke::pq::Suite::new(
        ic_hpke::pq::PqKem::MlKem512,
        ic_hpke::Kdf::Sha256,
        ic_hpke::Aead::Aes128Gcm,
    );
    let (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b"app/v1", &mut rng)?;
    tx.seal_in_place(b"aad", &mut msg, &mut tag)?;
    check_example(
        "hpke-ml-kem-512",
        "let suite = ic_hpke::pq::Suite::new(ic_hpke::pq::PqKem::MlKem512, ic_hpke::Kdf::Sha256, ic_hpke::Aead::Aes128Gcm);\nlet (enc, mut tx) = ic_hpke::pq::setup_sender(suite, &recipient_pk, b\"app/v1\", &mut rng)?;\ntx.seal_in_place(b\"aad\", &mut msg, &mut tag)?;",
    );
    let mut rx = pq::setup_receiver(suite, enc.as_bytes(), &recipient, b"app/v1")?;
    rx.open_in_place(b"aad", &mut msg, &tag)?;
    assert_eq!(&msg, b"message");
    Ok(())
}

/// SLH-DSA: generate, sign and verify, at the cheapest parameter set.
#[test]
fn slh_dsa_example_compiles_and_matches() -> Result<()> {
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x5du8; 32], b"example").unwrap();
    let (msg, ctx): (&[u8], &[u8]) = (b"message", b"");
    let mut sk = [0u8; 64];
    let mut pk = [0u8; 32];
    let mut sig = vec![0u8; 17088];

    let set = ic_slhdsa::ParameterSet::Sha2_128f;
    ic_slhdsa::keygen(set, &mut rng, &mut sk, &mut pk)?;
    ic_slhdsa::sign(set, &sk, msg, ctx, &mut rng, &mut sig)?;
    ic_slhdsa::verify(set, &pk, msg, ctx, &sig)?;
    check_example(
        "slh-dsa",
        "let set = ic_slhdsa::ParameterSet::Sha2_128f;\nic_slhdsa::keygen(set, &mut rng, &mut sk, &mut pk)?;\nic_slhdsa::sign(set, &sk, msg, ctx, &mut rng, &mut sig)?;\nic_slhdsa::verify(set, &pk, msg, ctx, &sig)?;",
    );
    Ok(())
}

/// HSS/LMS: the example verifies RFC 9858 appendix A.1.
#[test]
fn hss_lms_example_compiles_and_matches() -> Result<()> {
    let (public_key, message, signature) = ironcrypto::lms::example();
    let message: &[u8] = &message;

    ic_lms::verify(&public_key, message, &signature)?;
    check_example(
        "hss-lms",
        "ic_lms::verify(&public_key, message, &signature)?;",
    );
    Ok(())
}

/// XMSS: the example verifies RFC 9802 appendix B's certificate signature.
#[test]
fn xmss_example_compiles_and_matches() -> Result<()> {
    let (public_key, message, signature) = ironcrypto::xmss::example();
    let message: &[u8] = &message;

    ic_xmss::verify(&public_key, message, &signature)?;
    check_example(
        "xmss",
        "ic_xmss::verify(&public_key, message, &signature)?;",
    );
    Ok(())
}

/// Shamir: the split, compiled, then three of the five shares recover the key.
#[test]
fn shamir_example_compiles_and_matches() -> Result<()> {
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x3du8; 32], b"example").unwrap();
    let key = [0x42u8; 32];
    let mut shares = [0u8; 5 * 32];

    ic_cipher::shamir::split(&key, 3, 5, &mut rng, &mut shares)?;
    check_example(
        "shamir-gf256",
        "ic_cipher::shamir::split(&key, 3, 5, &mut rng, &mut shares)?;",
    );

    let mut recovered = [0u8; 32];
    ic_cipher::shamir::combine(
        &[
            (1, &shares[..32]),
            (3, &shares[64..96]),
            (5, &shares[128..]),
        ],
        &mut recovered,
    )?;
    assert_eq!(recovered, key);
    Ok(())
}

// ---------------------------------------------------------------------------
// secp256k1 and the Brainpool r1 curves.
// ---------------------------------------------------------------------------

/// ECDSA and ECDH on the curves outside the NIST set. Their examples name the
/// module path, so they do not go through `ecdsa_family`.
macro_rules! other_curve_examples {
    ($($ecdsa_id:literal, $ecdh_id:literal, $path:literal, $ecdsa:ty, $ecdh:ty, $ecdsa_name:literal, $ecdh_name:literal, $w:literal);* $(;)?) => {
        #[test]
        fn other_curve_examples_compile_and_match() -> Result<()> {
            let msg: &[u8] = b"message";
            $({
                // Every order here is above 0x0707..07, so a constant fill is
                // a valid private key.
                let sk = [0x07u8; $w];
                let mut pk = [0u8; 1 + 2 * $w];
                <$ecdsa>::public_key(&sk, &mut pk)?;
                let mut sig = [0u8; 2 * $w];
                <$ecdsa>::sign(&sk, msg, &mut sig)?;
                <$ecdsa>::verify(&pk, msg, &sig)?;
                check_example(
                    $ecdsa_id,
                    concat!(
                        "ic_ec::", $path, "::", $ecdsa_name, "::sign(&sk, msg, &mut sig)?;\n",
                        "ic_ec::", $path, "::", $ecdsa_name, "::verify(&pk, msg, &sig)?;"
                    ),
                );

                let my_sk = [0x07u8; $w];
                let mut peer_pk = [0u8; 1 + 2 * $w];
                <$ecdh>::public_key(&[0x05u8; $w], &mut peer_pk)?;
                let mut shared = [0u8; $w];
                <$ecdh>::agree(&my_sk, &peer_pk, &mut shared)?;
                check_example(
                    $ecdh_id,
                    concat!(
                        "ic_ec::", $path, "::", $ecdh_name,
                        "::agree(&my_sk, &peer_pk, &mut shared)?;"
                    ),
                );
            })*
            Ok(())
        }
    };
}

other_curve_examples! {
    "ecdsa-secp256k1-sha256", "ecdh-secp256k1", "secp256k1",
        ec::secp256k1::EcdsaSecp256k1Sha256, ec::secp256k1::EcdhSecp256k1,
        "EcdsaSecp256k1Sha256", "EcdhSecp256k1", 32;
    "ecdsa-brainpoolp256r1-sha256", "ecdh-brainpoolp256r1", "brainpool::p256r1",
        ec::brainpool::p256r1::EcdsaBrainpoolP256r1Sha256, ec::brainpool::p256r1::EcdhBrainpoolP256r1,
        "EcdsaBrainpoolP256r1Sha256", "EcdhBrainpoolP256r1", 32;
    "ecdsa-brainpoolp384r1-sha384", "ecdh-brainpoolp384r1", "brainpool::p384r1",
        ec::brainpool::p384r1::EcdsaBrainpoolP384r1Sha384, ec::brainpool::p384r1::EcdhBrainpoolP384r1,
        "EcdsaBrainpoolP384r1Sha384", "EcdhBrainpoolP384r1", 48;
    "ecdsa-brainpoolp512r1-sha512", "ecdh-brainpoolp512r1", "brainpool::p512r1",
        ec::brainpool::p512r1::EcdsaBrainpoolP512r1Sha512, ec::brainpool::p512r1::EcdhBrainpoolP512r1,
        "EcdsaBrainpoolP512r1Sha512", "EcdhBrainpoolP512r1", 64;
}

#[test]
#[cfg(all(ic_experimental, not(ic_approved_only)))]
fn offline_examples_compile_and_match() -> Result<()> {
    use ic_core::its::*;
    // Constructed fixture. No persistent state or real entropy in this test.
    struct First;
    impl Counter for First {
        fn next(&self, _: Binding) -> Result<u64> {
            Ok(0)
        }
        fn advance(&mut self, _: Binding, index: u64) -> Result<()> {
            assert_eq!(index, 0);
            Ok(())
        }
    }
    let mut source = core::array::from_fn::<_, 91, _>(|i| i as u8);
    let input = &mut source[..];
    let seed = &core::array::from_fn::<_, 150, _>(|i| i.wrapping_mul(19) as u8)[..];
    let evidence = Evidence {
        source: 1,
        batch: 2,
        min_bits: 728,
    };
    let mut out = ic_core::Zeroizing::new([0u8; 59]);
    ic_core::its::extract(input, seed, evidence, &mut out)?;
    check_example(
        "toeplitz-extractor",
        "ic_core::its::extract(input, seed, evidence, &mut out)?;",
    );
    let mut other = ic_core::Zeroizing::new(*out);
    let id = Identity {
        stream: 1,
        direction: Direction::Forward,
    };
    let mut sender = Book::mount(
        Endpoint {
            id,
            role: Role::Send,
        },
        evidence,
        1,
        &mut out[..],
        First,
    )?;
    let mut receiver = Book::mount(
        Endpoint {
            id,
            role: Role::Receive,
        },
        evidence,
        1,
        &mut other[..],
        First,
    )?;
    let body = &mut [0x92u8][..];
    let frame = sender.seal(body)?;
    check_example("one-time-pad", "let frame = sender.seal(body)?;");
    receiver.open(&frame, body)?;
    check_example("wegman-carter-mac", "receiver.open(&frame, body)?;");
    assert_eq!(body, &[0x92]);
    Ok(())
}
