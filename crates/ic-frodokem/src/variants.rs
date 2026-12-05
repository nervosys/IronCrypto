//! The two public types, FrodoKEM-1344-SHAKE and FrodoKEM-1344-AES: one
//! body, instantiated per generator of `A`.

use crate::kem::{
    self, CIPHERTEXT_LEN, ENCAPS_RANDOMNESS_LEN, KEYGEN_RANDOMNESS_LEN, PUBLIC_KEY_LEN,
    SECRET_KEY_LEN, SHARED_SECRET_LEN,
};
use crate::matrix::{GenAes, GenShake, MatrixA};
use ic_core::traits::{Algorithm, RandomSource, SelfTest};
use ic_core::{ensure, Result, Zeroize, Zeroizing};

/// Bytes of stack below the caller's frame that a one-shot operation scrubs
/// on return in hosted builds (`ic_core::stack_scrub`): more than the largest
/// operation's own frames, encapsulation's and decapsulation's, which hold
/// about 51 KiB with AES and four rows (the crate documentation's "Memory").
#[cfg(feature = "std")]
const STACK_SCRUB_BYTES: usize = 64 * 1024;

/// Intel's MCDT mitigation and a vector-register clear, held for a whole
/// operation, as ML-KEM holds them: the products on `S` and `S'` compile to
/// SIMD multiplications on x86-64, which are on Intel's MCDT list
/// (docs/CONSTANT_TIME.md, "MXCSR configuration dependent timing").
#[inline(always)]
fn guards() -> (ic_core::mcdt::Guard, ic_core::vregs::Wipe) {
    let wipe = ic_core::vregs::Wipe::new();
    (ic_core::mcdt::Guard::enter(), wipe)
}

/// A fixed-size view of a caller's buffer, or `InvalidLength`.
fn exact<const L: usize>(bytes: &[u8]) -> Result<&[u8; L]> {
    bytes
        .try_into()
        .map_err(|_| ic_core::err!(InvalidLength, "frodokem: a buffer has the wrong length"))
}

/// As [`exact`], mutably.
fn exact_mut<const L: usize>(bytes: &mut [u8]) -> Result<&mut [u8; L]> {
    bytes
        .try_into()
        .map_err(|_| ic_core::err!(InvalidLength, "frodokem: a buffer has the wrong length"))
}

/// The body every variant shares; `G` generates `A`.
struct Scheme<G>(core::marker::PhantomData<G>);

impl<G: MatrixA> Scheme<G> {
    #[inline(never)]
    fn keygen(
        randomness: &[u8; KEYGEN_RANDOMNESS_LEN],
        pk: &mut [u8; PUBLIC_KEY_LEN],
        sk: &mut [u8; SECRET_KEY_LEN],
    ) -> Result<()> {
        let _guards = guards();
        let outcome = kem::keygen::<G>(randomness, sk).and_then(|()| {
            pk.copy_from_slice(kem::public_key_of(sk)?);
            Ok(())
        });
        if outcome.is_err() {
            // Nothing half-made is left behind, `S^T` least of all.
            sk.zeroize();
            pk.zeroize();
        }
        outcome
    }

    #[inline(never)]
    fn encapsulate(
        randomness: &[u8; ENCAPS_RANDOMNESS_LEN],
        pk: &[u8; PUBLIC_KEY_LEN],
        ct: &mut [u8; CIPHERTEXT_LEN],
        shared: &mut [u8; SHARED_SECRET_LEN],
    ) -> Result<()> {
        let _guards = guards();
        let outcome = kem::encapsulate::<G>(randomness, pk, ct, shared);
        if outcome.is_err() {
            shared.zeroize();
        }
        outcome
    }

    #[inline(never)]
    fn decapsulate(
        sk: &[u8; SECRET_KEY_LEN],
        ct: &[u8; CIPHERTEXT_LEN],
        shared: &mut [u8; SHARED_SECRET_LEN],
    ) -> Result<()> {
        let _guards = guards();
        let outcome = kem::decapsulate::<G>(sk, ct, shared);
        if outcome.is_err() {
            shared.zeroize();
        }
        outcome
    }
}

/// Scrub the stack an operation used, in hosted builds, and pass its
/// outcome on.
#[inline(always)]
fn scrubbed(outcome: Result<()>) -> Result<()> {
    #[cfg(feature = "std")]
    ic_core::stack_scrub::<STACK_SCRUB_BYTES>();
    outcome
}

/// SHA-256 of `data`, for the self-tests' digests.
fn sha256(data: &[u8]) -> [u8; 32] {
    use ic_core::traits::internal::Digest;
    let mut h = ic_hash::Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut d = [0u8; 32];
    d.copy_from_slice(out.as_ref());
    d
}

/// One known-answer case for the self-test: the randomness the KAT
/// generator drew, and digests of what it printed.
struct Kat {
    keygen: &'static str,
    encaps: &'static str,
    pk_sha256: &'static str,
    sk_sha256: &'static str,
    ct_sha256: &'static str,
    ss: &'static str,
}

/// Key generation, encapsulation and decapsulation of `kat`, each output
/// compared with the case; the public key is taken from inside the secret
/// key, which saves the self-test a 21 KiB buffer.
fn known_answer<G: MatrixA>(kat: &Kat) -> Result<()> {
    let mut keygen = Zeroizing::new([0u8; KEYGEN_RANDOMNESS_LEN]);
    ic_core::codec::hex_decode(kat.keygen.as_bytes(), &mut keygen[..])?;
    let mut encaps = Zeroizing::new([0u8; ENCAPS_RANDOMNESS_LEN]);
    ic_core::codec::hex_decode(kat.encaps.as_bytes(), &mut encaps[..])?;
    let mut want = [0u8; 32];

    let mut sk = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    {
        let _guards = guards();
        kem::keygen::<G>(&keygen, &mut sk)?;
    }
    let pk = kem::public_key_of(&sk)?;
    ic_core::codec::hex_decode(kat.pk_sha256.as_bytes(), &mut want)?;
    let pk_ok = ic_core::ct::verify(&want, &sha256(pk));
    ic_core::codec::hex_decode(kat.sk_sha256.as_bytes(), &mut want)?;
    let sk_ok = ic_core::ct::verify(&want, &sha256(&sk[..]));

    let mut ct = [0u8; CIPHERTEXT_LEN];
    let mut sent = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    Scheme::<G>::encapsulate(&encaps, pk, &mut ct, &mut sent)?;
    ic_core::codec::hex_decode(kat.ct_sha256.as_bytes(), &mut want)?;
    let ct_ok = ic_core::ct::verify(&want, &sha256(&ct));
    ic_core::codec::hex_decode(kat.ss.as_bytes(), &mut want)?;
    let ss_ok = ic_core::ct::verify(&want, &sent[..]);

    let mut received = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    Scheme::<G>::decapsulate(&sk, &ct, &mut received)?;
    let agree = ic_core::ct::verify(&want, &received[..]);

    ensure!(
        pk_ok && sk_ok && ct_ok && ss_ok && agree,
        SelfTestFailed,
        "frodokem-1344: a known-answer value differs"
    );
    Ok(())
}

macro_rules! frodo_kem {
    ($name:ident, $gen:ty, $id:literal, $display:literal, $prg:literal, $kat:expr) => {
        #[doc = concat!(
                    $display, ", draft-longa-cfrg-frodokem-03, with `A` generated by ", $prg,
                    ". Not FIPS approved; use only in a hybrid that includes an ECDH share \
             (see the crate documentation)."
                )]
        #[derive(Debug, Clone, Copy)]
        pub struct $name;

        impl $name {
            /// Generate a key pair, drawing `s || seedSE || z` from `rng`.
            ///
            /// No pairwise consistency test runs on the new pair: it would
            /// triple the cost of key generation, and FrodoKEM is not an
            /// approved algorithm, so FIPS 140-3's requirement for one does not
            /// reach it. The known-answer self-test covers the arithmetic.
            pub fn keygen<R: RandomSource + ?Sized>(
                rng: &mut R,
                pk: &mut [u8; PUBLIC_KEY_LEN],
                sk: &mut [u8; SECRET_KEY_LEN],
            ) -> Result<()> {
                ic_core::module::operational()?;
                let mut randomness = Zeroizing::new([0u8; KEYGEN_RANDOMNESS_LEN]);
                rng.fill(&mut randomness[..])?;
                scrubbed(Scheme::<$gen>::keygen(&randomness, pk, sk))
            }

            /// `KeyGenInternal` (section 7.1.1) with its seeds given:
            /// `randomness` is `s || seedSE || z`, 32, 64 and 16 bytes. For
            /// known-answer tests, and for regenerating a key from stored
            /// seeds, which are then as secret as the key.
            pub fn keygen_deterministic(
                randomness: &[u8; KEYGEN_RANDOMNESS_LEN],
                pk: &mut [u8; PUBLIC_KEY_LEN],
                sk: &mut [u8; SECRET_KEY_LEN],
            ) -> Result<()> {
                ic_core::module::operational()?;
                scrubbed(Scheme::<$gen>::keygen(randomness, pk, sk))
            }

            /// Encapsulate to `pk`, drawing `u || salt` from `rng`.
            ///
            /// Every 21,520-byte string is a public key the algorithm
            /// accepts, so there is no key check to fail.
            pub fn encapsulate<R: RandomSource + ?Sized>(
                rng: &mut R,
                pk: &[u8; PUBLIC_KEY_LEN],
                ct: &mut [u8; CIPHERTEXT_LEN],
                shared: &mut [u8; SHARED_SECRET_LEN],
            ) -> Result<()> {
                ic_core::module::operational()?;
                let mut randomness = Zeroizing::new([0u8; ENCAPS_RANDOMNESS_LEN]);
                rng.fill(&mut randomness[..])?;
                scrubbed(Scheme::<$gen>::encapsulate(&randomness, pk, ct, shared))
            }

            /// `Encapsulate` (section 7.2) with `u || salt` given, 32 and
            /// 64 bytes. For known-answer tests only: reusing `u` with a key
            /// gives the same shared secret again.
            pub fn encapsulate_deterministic(
                randomness: &[u8; ENCAPS_RANDOMNESS_LEN],
                pk: &[u8; PUBLIC_KEY_LEN],
                ct: &mut [u8; CIPHERTEXT_LEN],
                shared: &mut [u8; SHARED_SECRET_LEN],
            ) -> Result<()> {
                ic_core::module::operational()?;
                scrubbed(Scheme::<$gen>::encapsulate(randomness, pk, ct, shared))
            }

            /// Decapsulate.
            ///
            /// Never fails on a malformed ciphertext: one that does not
            /// re-encrypt to itself yields a pseudorandom secret derived
            /// from the secret value `s` (implicit rejection), so an attacker
            /// learns nothing from the answer. The comparison covers every
            /// bit of `c1` and `c2` and the choice of secret is constant
            /// time.
            pub fn decapsulate(
                sk: &[u8; SECRET_KEY_LEN],
                ct: &[u8; CIPHERTEXT_LEN],
                shared: &mut [u8; SHARED_SECRET_LEN],
            ) -> Result<()> {
                ic_core::module::operational()?;
                scrubbed(Scheme::<$gen>::decapsulate(sk, ct, shared))
            }

            /// [`Self::keygen`] into buffers of any type, such as `Vec`s:
            /// `InvalidLength` unless they are exactly [`PUBLIC_KEY_LEN`] and
            /// [`SECRET_KEY_LEN`] bytes.
            pub fn keygen_slices<R: RandomSource + ?Sized>(
                rng: &mut R,
                pk: &mut [u8],
                sk: &mut [u8],
            ) -> Result<()> {
                let pk = exact_mut::<PUBLIC_KEY_LEN>(pk)?;
                let sk = exact_mut::<SECRET_KEY_LEN>(sk)?;
                Self::keygen(rng, pk, sk)
            }

            /// [`Self::encapsulate`] on slices: `InvalidLength` unless each is
            /// exactly its constant's length.
            pub fn encapsulate_slices<R: RandomSource + ?Sized>(
                rng: &mut R,
                pk: &[u8],
                ct: &mut [u8],
                shared: &mut [u8],
            ) -> Result<()> {
                let pk = exact::<PUBLIC_KEY_LEN>(pk)?;
                let ct = exact_mut::<CIPHERTEXT_LEN>(ct)?;
                let shared = exact_mut::<SHARED_SECRET_LEN>(shared)?;
                Self::encapsulate(rng, pk, ct, shared)
            }

            /// [`Self::decapsulate`] on slices: `InvalidLength` unless each is
            /// exactly its constant's length.
            pub fn decapsulate_slices(sk: &[u8], ct: &[u8], shared: &mut [u8]) -> Result<()> {
                let sk = exact::<SECRET_KEY_LEN>(sk)?;
                let ct = exact::<CIPHERTEXT_LEN>(ct)?;
                let shared = exact_mut::<SHARED_SECRET_LEN>(shared)?;
                Self::decapsulate(sk, ct, shared)
            }

            /// The public key inside a secret key (bytes 32 to 21,552).
            pub fn public_key(sk: &[u8; SECRET_KEY_LEN]) -> Result<&[u8; PUBLIC_KEY_LEN]> {
                kem::public_key_of(sk)
            }
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $display;
        }

        impl SelfTest for $name {
            /// Key generation, encapsulation and decapsulation of the
            /// designers' known-answer case 0 (the provenance is on the
            /// `Kat` constants in this module's source), comparing SHA-256 of the public key, secret
            /// key and ciphertext, and the shared secret in full, both as
            /// encapsulated and as decapsulated.
            ///
            /// Holds a secret key and a ciphertext, 64 KiB, on the stack, as
            /// well as what the operations hold.
            fn self_test() -> Result<()> {
                known_answer::<$gen>(&$kat)
            }
        }
    };
}

/// Count 0 of `PQCkemKAT_43088_shake.rsp` (microsoft/PQCrypto-LWEKE at
/// 6f92cb7bb5e1a060c8b40913a003ed0aa63bd080, SHA-256 05cdb3da...88dd). The
/// randomness is what NIST's CTR_DRBG (`rng.c`), seeded with the case's
/// `seed`, returns to `crypto_kem_keypair` (112 bytes) and then to
/// `crypto_kem_enc` (96 bytes): `the_self_test_randomness_is_the_drbgs`
/// derives it again from the seed. The digests and `ss` are from
/// `testvectors/frodokem-1344-shake.json`, which `scripts/gen_frodokem_vectors.py`
/// extracts from the pinned file.
const KAT_SHAKE: Kat = Kat {
    keygen: "\
         7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d\
         b505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a\
         3e784ccb7ebcdcfd45542b7f6af778742e0f4479175084aa488b3b74340678aa\
         38e22e9628b0a161fdeb0bd252173b9c",
    encaps: "\
         9f08587687ff66765c671de73e918d2823ca573ff4e7a31a9160324026e540ea\
         cb3a04e0d54c75deb9705bfdfbdf935a7528802ee6e5b0c6a73b2b761d9bd084\
         8a6e4cf3fc4ca84f14e0331af35bfef41e42b13a6dae6df937f738c1857ba1ca",
    pk_sha256: "974d5514fb13114bb667527e84090b6de0dfeea01435c60a3edc570d331a5bd6",
    sk_sha256: "02d4f71096b36f46a903f77fcc9b7764366d9a8f84f06c9f86c464cf69526d8f",
    ct_sha256: "aa07799759e87ad1d080b2d1eb31d11e3ef93e665df9a8bae5027f4e40fc7a46",
    ss: "8d20f971464df19e0561bdd385afd0e2ef0ce212efd45a632f5d2c64f3d66aac",
};

/// Count 0 of `PQCkemKAT_43088.rsp` (the same commit, SHA-256
/// 1c866df7...de34), as for [`KAT_SHAKE`]. The two files share their seeds,
/// so the randomness is the same and only the outputs differ.
const KAT_AES: Kat = Kat {
    keygen: "\
         7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d\
         b505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a\
         3e784ccb7ebcdcfd45542b7f6af778742e0f4479175084aa488b3b74340678aa\
         38e22e9628b0a161fdeb0bd252173b9c",
    encaps: "\
         9f08587687ff66765c671de73e918d2823ca573ff4e7a31a9160324026e540ea\
         cb3a04e0d54c75deb9705bfdfbdf935a7528802ee6e5b0c6a73b2b761d9bd084\
         8a6e4cf3fc4ca84f14e0331af35bfef41e42b13a6dae6df937f738c1857ba1ca",
    pk_sha256: "e283bfd59bcca4da5380bca9e43c0dfcc3b3b2b4d3f3a02c642e0d439203ee81",
    sk_sha256: "ee4a3360945b718fb10474e9c664e2c39bd77dfd6bfeba733c10d26950f462ce",
    ct_sha256: "4a377dba12e378eb9a82320281c9e86108d831b2debae1e19cc5195fe86d7320",
    ss: "376955161273fc667f3feae5ec98681820dbd759971bb0a2d2bec4510f557e83",
};

frodo_kem!(
    FrodoKem1344Shake,
    GenShake,
    "frodokem-1344-shake",
    "FrodoKEM-1344-SHAKE",
    "SHAKE128 (section 6.7.2)",
    KAT_SHAKE
);
frodo_kem!(
    FrodoKem1344Aes,
    GenAes,
    "frodokem-1344-aes",
    "FrodoKEM-1344-AES",
    "AES128 (section 6.7.1)",
    KAT_AES
);

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::traits::Drbg;

    /// Count 0's seed, as both KAT files and both vector files give it.
    const SEED_0: &str = "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1";

    /// The self-tests' randomness is NIST's CTR_DRBG output for count 0's
    /// seed, 112 bytes then 96, derived here again rather than trusted, and
    /// the two variants share it, as their KAT files share their seeds.
    #[test]
    fn the_self_test_randomness_is_the_drbgs() {
        let mut seed = [0u8; 48];
        ic_core::codec::hex_decode(SEED_0.as_bytes(), &mut seed).unwrap();
        let mut drbg = ic_drbg::CtrDrbg::instantiate(&seed, &[], &[]).unwrap();
        let mut keygen = [0u8; KEYGEN_RANDOMNESS_LEN];
        let mut encaps = [0u8; ENCAPS_RANDOMNESS_LEN];
        drbg.generate(&[], &mut keygen).unwrap();
        drbg.generate(&[], &mut encaps).unwrap();
        let hex = |b: &[u8]| {
            b.iter()
                .map(|x| std::format!("{x:02x}"))
                .collect::<std::string::String>()
        };
        std::println!("keygen {}\nencaps {}", hex(&keygen), hex(&encaps));
        for kat in [&KAT_SHAKE, &KAT_AES] {
            assert_eq!(kat.keygen, hex(&keygen));
            assert_eq!(kat.encaps, hex(&encaps));
        }
    }
}
