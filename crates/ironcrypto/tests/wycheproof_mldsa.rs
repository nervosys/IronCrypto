//! ML-DSA-44, -65 and -87 against Project Wycheproof.
//!
//! The nine files are C2SP/wycheproof `testvectors_v1/` at commit
//! 12fd3aaf33eb5fa1f52e026912ee00c054f9d984, unmodified, in
//! `testvectors/sources/wycheproof/` (each file's SHA-256 is in
//! `testvectors/sources/SHA256SUMS`, which `cavp.rs` checks):
//! `mldsa_{44,65,87}_verify_test.json`, `mldsa_{44,65,87}_sign_seed_test.json`
//! and `mldsa_{44,65,87}_sign_noseed_test.json`. They are applied as the
//! repository's `doc/mldsa.md` at that commit says. Wycheproof is a collection
//! of cases built to catch implementation mistakes, not a standard.
//!
//! - **verify**: each signature verifies or not as `result` says. A public key
//!   or signature of the wrong length cannot reach `verify`, whose arguments
//!   are fixed-size arrays; such a case must be `invalid`, and is counted.
//! - **sign_seed**: the key pair is generated from `privateSeed` and must be
//!   the group's `publicKey`; each signature is reproduced byte for byte
//!   (deterministic, or hedged with the case's `rnd`) and then verified. A
//!   seed of the wrong length cannot reach `keygen`, and is counted.
//! - **sign_noseed**: the same, from the semi-expanded private key.
//!
//! A context over 255 bytes must be refused by both signing and verifying.
//! Every valid signing case that gives a message also gives `mu`, and
//! `mu(pk, msg, ctx)` must equal it: that is FIPS 204's external mu, Algorithm
//! 7 line 6, for a pure signature. A case that gives only `mu`, flagged
//! `Internal`, is signed through `sign_mu`, reproduced byte for byte, and
//! verified through `verify_mu`.
//!
//! Every file is run twice: through the default entry points, and through the
//! allocation-free `_streamed` ones (`keygen_streamed`, `sign_streamed`,
//! `verify_streamed`, `sign_mu_streamed`, `verify_mu_streamed`), which with
//! `std` take a different path to the same bytes.

use std::collections::BTreeMap;

use ic_vectors::{hex, read_source};
use ironcrypto::mldsa::{sign, sign44, sign87};

type Tally = BTreeMap<String, usize>;

fn count(t: &mut Tally, key: impl Into<String>) {
    *t.entry(key.into()).or_insert(0) += 1;
}

fn unhex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

fn file(name: &str) -> ic_json::Json {
    let path = format!("wycheproof/{name}");
    let bytes = read_source(&path)
        .unwrap_or_else(|| panic!("testvectors/sources/{path} is bundled and must be present"));
    ic_json::parse(std::str::from_utf8(&bytes).unwrap()).expect("json")
}

fn str_field<'a>(v: &'a ic_json::Json, k: &str) -> Option<&'a str> {
    v.get(k).and_then(|x| x.as_str())
}

fn flags(case: &ic_json::Json) -> Vec<String> {
    case.get("flags")
        .and_then(|f| f.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// `sign(sk, msg, ctx, rnd, sig)`, over slices.
type SignFn = fn(&[u8], &[u8], &[u8], &[u8; 32], &mut [u8]) -> bool;
/// `verify(pk, msg, ctx, sig)`, over slices.
type VerifyFn = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;
/// `sign_mu(sk, mu, rnd, sig)`, over slices.
type SignMuFn = fn(&[u8], &[u8], &[u8; 32], &mut [u8]) -> bool;
/// `verify_mu(pk, mu, sig)`, over slices.
type VerifyMuFn = fn(&[u8], &[u8], &[u8]) -> bool;
/// `mu(pk, msg, ctx, out)`.
type MuFn = fn(&[u8], &[u8], &[u8], &mut [u8; 64]) -> bool;

/// Prepared verifying key object-safe adapter so every Wycheproof group
/// prepares one key and runs every case through it.
trait PreparedVk {
    fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool;
    fn verify_mu(&self, mu: &[u8], sig: &[u8]) -> bool;
    fn mu(&self, msg: &[u8], ctx: &[u8], out: &mut [u8; 64]) -> bool;
}

/// One parameter set's functions, so each file is read by one loop.
struct Set {
    name: &'static str,
    pk_len: usize,
    sk_len: usize,
    sig_len: usize,
    keygen: fn(&[u8], &mut [u8], &mut [u8]) -> bool,
    sign: SignFn,
    verify: VerifyFn,
    sign_mu: SignMuFn,
    verify_mu: VerifyMuFn,
    mu: MuFn,
    prepare: fn(&[u8]) -> Box<dyn PreparedVk>,
    prepare_streamed: fn(&[u8]) -> Box<dyn PreparedVk>,
}

macro_rules! impl_prepared_vk {
    ($m:ident) => {
        impl PreparedVk for $m::PreparedVerifyingKey {
            fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                self.verify(msg, ctx, sig.try_into().unwrap())
            }
            fn verify_mu(&self, mu: &[u8], sig: &[u8]) -> bool {
                self.verify_mu(mu.try_into().unwrap(), sig.try_into().unwrap())
            }
            fn mu(&self, msg: &[u8], ctx: &[u8], out: &mut [u8; 64]) -> bool {
                self.mu(msg, ctx, out)
            }
        }
    };
}
impl_prepared_vk!(sign44);
impl_prepared_vk!(sign);
impl_prepared_vk!(sign87);

macro_rules! set {
    ($name:literal, $m:ident) => {
        set!($name, $m, keygen, sign, verify, sign_mu, verify_mu)
    };
    ($name:literal, $m:ident, $keygen:ident, $sign:ident, $verify:ident, $sign_mu:ident, $verify_mu:ident) => {
        Set {
            name: $name,
            pk_len: $m::PUBLIC_KEY_LEN,
            sk_len: $m::SECRET_KEY_LEN,
            sig_len: $m::SIGNATURE_LEN,
            keygen: |seed, pk, sk| {
                $m::$keygen(
                    seed.try_into().unwrap(),
                    pk.try_into().unwrap(),
                    sk.try_into().unwrap(),
                )
            },
            sign: |sk, msg, ctx, rnd, sig| {
                $m::$sign(
                    sk.try_into().unwrap(),
                    msg,
                    ctx,
                    rnd,
                    sig.try_into().unwrap(),
                )
            },
            verify: |pk, msg, ctx, sig| {
                $m::$verify(pk.try_into().unwrap(), msg, ctx, sig.try_into().unwrap())
            },
            sign_mu: |sk, mu, rnd, sig| {
                $m::$sign_mu(
                    sk.try_into().unwrap(),
                    mu.try_into().unwrap(),
                    rnd,
                    sig.try_into().unwrap(),
                )
            },
            verify_mu: |pk, mu, sig| {
                $m::$verify_mu(
                    pk.try_into().unwrap(),
                    mu.try_into().unwrap(),
                    sig.try_into().unwrap(),
                )
            },
            mu: |pk, msg, ctx, out| $m::mu(pk.try_into().unwrap(), msg, ctx, out),
            prepare: |pk| Box::new($m::PreparedVerifyingKey::new(pk.try_into().unwrap()).unwrap()),
            prepare_streamed: |pk| {
                Box::new($m::PreparedVerifyingKey::new_streamed(pk.try_into().unwrap()).unwrap())
            },
        }
    };
}

fn sets() -> [Set; 3] {
    [set!("44", sign44), set!("65", sign), set!("87", sign87)]
}

/// The `_streamed` entry points, which allocate nothing.
fn streamed_sets() -> [Set; 3] {
    macro_rules! streamed {
        ($name:literal, $m:ident) => {
            set!(
                $name,
                $m,
                keygen_streamed,
                sign_streamed,
                verify_streamed,
                sign_mu_streamed,
                verify_mu_streamed
            )
        };
    }
    [
        streamed!("44", sign44),
        streamed!("65", sign),
        streamed!("87", sign87),
    ]
}

fn groups(f: &ic_json::Json) -> &[ic_json::Json] {
    f.get("testGroups").and_then(|g| g.as_array()).unwrap()
}

fn tests(g: &ic_json::Json) -> &[ic_json::Json] {
    g.get("tests").and_then(|g| g.as_array()).unwrap()
}

#[test]
fn wycheproof_mldsa_verify() {
    verify_files(&sets());
}

/// The same cases through `verify_streamed`.
#[test]
fn wycheproof_mldsa_verify_streamed() {
    verify_files(&streamed_sets());
}

/// Every case in the three verify files, judged.
fn verify_files(sets: &[Set; 3]) {
    let mut tally = Tally::new();
    for set in sets {
        let f = file(&format!("mldsa_{}_verify_test.json", set.name));
        for g in groups(&f) {
            let pk = unhex(str_field(g, "publicKey").unwrap());
            let prepared =
                (pk.len() == set.pk_len).then(|| ((set.prepare)(&pk), (set.prepare_streamed)(&pk)));
            for case in tests(g) {
                let id = case.get("tcId").and_then(|x| x.as_i64()).unwrap();
                let at = format!("ML-DSA-{} verify tc {id}", set.name);
                let valid = match str_field(case, "result").unwrap() {
                    "valid" => true,
                    "invalid" => false,
                    other => panic!("{at}: verdict {other}"),
                };
                let msg = unhex(str_field(case, "msg").unwrap());
                let ctx = unhex(str_field(case, "ctx").unwrap_or(""));
                let sig = unhex(str_field(case, "sig").unwrap());
                if pk.len() != set.pk_len || sig.len() != set.sig_len {
                    assert!(!valid, "{at}: a valid case of the wrong length");
                    count(&mut tally, "wrong length: refused by type");
                    continue;
                }
                let got = (set.verify)(&pk, &msg, &ctx, &sig);
                assert_eq!(got, valid, "{at}");
                let (pvk, pvk_s) = prepared.as_ref().unwrap();
                assert_eq!(pvk.verify(&msg, &ctx, &sig), got, "{at}: prepared");
                assert_eq!(
                    pvk_s.verify(&msg, &ctx, &sig),
                    got,
                    "{at}: prepared streamed"
                );
                count(
                    &mut tally,
                    if valid {
                        "valid accepted"
                    } else {
                        "invalid refused"
                    },
                );
            }
        }
    }
    println!("{tally:#?}");
    assert_eq!(tally.values().sum::<usize>(), VERIFY_CASES);
}

/// Cases in the three verify files.
const VERIFY_CASES: usize = 180 + 210 + 241;

/// The two `sign_noseed` cases each file flags `InvalidPrivateKey` (tcIds
/// 52 and 53 for ML-DSA-44, 56 and 57 for -65, 47 and 48 for -87) give a
/// semi-expanded key whose `s1`, or `s2`, has a coefficient outside
/// [-eta, eta], and must be refused. `sign` signed all six, and each
/// signature verified, until it checked the range before signing.
#[test]
fn wycheproof_mldsa_sign() {
    check_sign_tally(&sign_files(&sets()));
}

/// The same cases through the `_streamed` signers, the refusals included.
#[test]
fn wycheproof_mldsa_sign_streamed() {
    check_sign_tally(&sign_files(&streamed_sets()));
}

fn check_sign_tally(tally: &Tally) {
    // Cases in the six sign files, and the groups that carry a 32-byte seed.
    let cases = tally.values().sum::<usize>() - tally["key pair generated from the seed"];
    assert_eq!(cases, 86 + 73 + 105 + 78 + 96 + 69);
    assert_eq!(tally["InvalidPrivateKey: signing refused"], 6);
}

/// Every case in the six sign files, judged.
fn sign_files(sets: &[Set; 3]) -> Tally {
    let mut tally = Tally::new();
    for set in sets {
        for kind in ["seed", "noseed"] {
            let f = file(&format!("mldsa_{}_sign_{kind}_test.json", set.name));
            for g in groups(&f) {
                // A group whose private key is the wrong length has no public key.
                let pk = unhex(str_field(g, "publicKey").unwrap_or(""));
                // The private key, from the seed or as given.
                let key = if kind == "seed" {
                    unhex(str_field(g, "privateSeed").unwrap())
                } else {
                    unhex(str_field(g, "privateKey").unwrap())
                };
                let sk = if kind == "seed" && key.len() == 32 {
                    let (mut got_pk, mut sk) = (vec![0u8; set.pk_len], vec![0u8; set.sk_len]);
                    assert!((set.keygen)(&key, &mut got_pk, &mut sk));
                    assert_eq!(hex(&got_pk), hex(&pk), "ML-DSA-{} keygen", set.name);
                    count(&mut tally, "key pair generated from the seed");
                    Some(sk)
                } else if kind == "noseed" && key.len() == set.sk_len {
                    Some(key)
                } else {
                    None
                };
                let prepared = (pk.len() == set.pk_len)
                    .then(|| ((set.prepare)(&pk), (set.prepare_streamed)(&pk)));
                for case in tests(g) {
                    let id = case.get("tcId").and_then(|x| x.as_i64()).unwrap();
                    let at = format!("ML-DSA-{} sign_{kind} tc {id}", set.name);
                    let valid = str_field(case, "result").unwrap() == "valid";
                    let flags = flags(case);
                    let Some(sk) = &sk else {
                        assert!(!valid, "{at}: a valid case with a key of the wrong length");
                        count(&mut tally, "key of the wrong length: refused by type");
                        continue;
                    };
                    let mut rnd = [0u8; 32];
                    if let Some(r) = str_field(case, "rnd") {
                        rnd.copy_from_slice(&unhex(r));
                    }
                    let Some(msg) = str_field(case, "msg") else {
                        assert!(flags.iter().any(|f| f == "Internal"), "{at}: no msg");
                        assert!(valid, "{at}: an invalid mu-only case");
                        let mu = unhex(str_field(case, "mu").unwrap());
                        let mut sig = vec![0u8; set.sig_len];
                        assert!((set.sign_mu)(sk, &mu, &rnd, &mut sig), "{at}: not signed");
                        assert_eq!(hex(&sig), str_field(case, "sig").unwrap(), "{at}");
                        assert!((set.verify_mu)(&pk, &mu, &sig), "{at}: does not verify");
                        if let Some((pvk, pvk_s)) = &prepared {
                            assert!(pvk.verify_mu(&mu, &sig), "{at}: prepared verify_mu");
                            assert!(
                                pvk_s.verify_mu(&mu, &sig),
                                "{at}: prepared streamed verify_mu"
                            );
                        }
                        count(&mut tally, "mu only: signature reproduced through sign_mu");
                        continue;
                    };
                    let bad_key = flags.iter().any(|f| f == "InvalidPrivateKey");
                    let msg = unhex(msg);
                    let ctx = unhex(str_field(case, "ctx").unwrap_or(""));
                    let mut sig = vec![0u8; set.sig_len];
                    let signed = (set.sign)(sk, &msg, &ctx, &rnd, &mut sig);
                    if !valid {
                        assert!(!signed, "{at}: invalid and signed ({flags:?})");
                        count(
                            &mut tally,
                            if bad_key {
                                "InvalidPrivateKey: signing refused"
                            } else {
                                "invalid: signing refused"
                            },
                        );
                        continue;
                    }
                    assert!(signed, "{at}: valid and not signed");
                    assert_eq!(hex(&sig), str_field(case, "sig").unwrap(), "{at}");
                    assert!((set.verify)(&pk, &msg, &ctx, &sig), "{at}: does not verify");
                    let mut mu = [0u8; 64];
                    assert!((set.mu)(&pk, &msg, &ctx, &mut mu), "{at}: no mu");
                    assert_eq!(hex(&mu), str_field(case, "mu").unwrap(), "{at}: mu");
                    assert!((set.verify_mu)(&pk, &mu, &sig), "{at}: verify_mu");
                    if let Some((pvk, pvk_s)) = &prepared {
                        assert!(pvk.verify(&msg, &ctx, &sig), "{at}: prepared verify");
                        assert!(
                            pvk_s.verify(&msg, &ctx, &sig),
                            "{at}: prepared streamed verify"
                        );
                        let mut pmu = [0u8; 64];
                        assert!(pvk.mu(&msg, &ctx, &mut pmu), "{at}: prepared mu");
                        assert_eq!(pmu, mu, "{at}: prepared mu bytes");
                        assert!(pvk.verify_mu(&mu, &sig), "{at}: prepared verify_mu");
                        assert!(
                            pvk_s.verify_mu(&mu, &sig),
                            "{at}: prepared streamed verify_mu"
                        );
                    }
                    count(&mut tally, format!("{kind}: signature reproduced"));
                }
            }
        }
    }
    println!("{tally:#?}");
    tally
}
