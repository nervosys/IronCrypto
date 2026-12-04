//! Every key derivation in the protocol, one function per function the
//! specifications name, and the AEAD calls with protocol-dictated nonces.
//!
//! The names follow the documents: PQXDH revision 3 section 2.2 (`KDF`), the
//! Double Ratchet revision 4 sections 3.1, 4.2, 5.2, 6.3 and 7.2 (`KDF_RK`,
//! `KDF_RK_HE`, `KDF_CK`, `KDF_SCKA_INIT`, `KDF_SCKA_RK`, `KDF_SCKA_CK`,
//! `KDF_HYBRID`, `ENCRYPT`, `HENCRYPT`), and the ML-KEM Braid revision 1
//! section 2.2 (`KDF_AUTH`, `KDF_OK`) and 2.4 (`MacHdr`, `MacCt`). The tests in
//! `src/transcription.rs` recompute each from the specification text with
//! HMAC alone and compare, for both suites.
//!
//! Every function takes the [`Suite`]: its `hash` is SHA-256 for
//! [`Suite::X25519`] and SHA-512 for [`Suite::Cnsa2`] (the specifications'
//! "SHA-256 or SHA-512"), its `aead` ChaCha20-Poly1305 or AES-256-GCM, and its
//! protocol strings are its [`Labels`]. The constructions are the same for
//! both; only the parameters change.

use crate::suite::Suite;
use crate::wire::{key32, Key32, SecretBytes};
use alloc::vec::Vec;
use ic_cipher::{Aes256Gcm, ChaCha20Poly1305};
use ic_core::traits::internal::Mac;
use ic_core::traits::Aead;
use ic_core::{ensure, Result, Zeroizing};
use ic_kdf::Hkdf;
use ic_mac::{HmacSha256, HmacSha512};

/// A suite's protocol strings. Every one differs between the suites, so no
/// key, MAC or signature of one suite can be taken for one of the other.
#[derive(Debug)]
pub struct Labels {
    /// PQXDH's `info`, in section 2.2's `info_curve_hash_pqkem` form.
    pub pqxdh_info: &'static [u8],
    /// Expanding PQXDH's `SK` into the Triple Ratchet's four initial secrets.
    pub split: &'static [u8],
    /// `KDF_RK_HE`'s info prefix; the two ratchet public keys follow.
    pub dr_root: &'static [u8],
    /// `SPQR_PROTOCOL_INFO`.
    pub spqr: &'static [u8],
    /// The ML-KEM Braid's `PROTOCOL_INFO`.
    pub braid: &'static [u8],
    /// `TR_PROTOCOL_INFO`.
    pub tr: &'static [u8],
    /// ENCRYPT's key-and-nonce derivation.
    pub message: &'static [u8],
    /// HENCRYPT's key-and-nonce derivation.
    pub header: &'static [u8],
    /// The associated data's leading label.
    pub ad: &'static [u8],
    /// The PQXDH transcript hash's leading label.
    pub transcript: &'static [u8],
    /// The initial message's base (session id) hash's leading label.
    pub base: &'static [u8],
    /// The identity binding signature's label.
    pub binding: &'static [u8],
    /// The signed curve prekey's signature label.
    pub prekey_signed: &'static [u8],
    /// The one-time curve prekey's signature label.
    pub prekey_one_time: &'static [u8],
    /// The KEM prekey's signature label.
    pub prekey_kem: &'static [u8],
    /// The mailbox key's signature label.
    pub mailbox: &'static [u8],
    /// Sealed sender's key-and-nonce derivation.
    pub sealed: &'static [u8],
    /// The session state blob's key-and-nonce derivation.
    pub state_session: &'static [u8],
    /// The prekey store blob's key-and-nonce derivation.
    pub state_prekeys: &'static [u8],
}

/// The X25519 suite's strings: those ic-ratchet has used from the start. The
/// curve field of `pqxdh_info` says X25519 agreement with a separate Ed25519
/// identity, which is the deviation from Signal's PQXDH (no XEdDSA).
pub const X25519_LABELS: Labels = Labels {
    pqxdh_info: b"IronCrypto-ic-ratchet-v1_X25519+Ed25519_SHA-256_ML-KEM-1024",
    split: b"IronCrypto-ic-ratchet-v1 split",
    dr_root: b"IronCrypto-ic-ratchet-v1 DR root",
    spqr: b"IronCrypto-ic-ratchet-v1_SPQR_ML-KEM-1024_SHA-256",
    braid: b"IronCrypto-ic-ratchet-v1_Braid_ML-KEM-1024_SHA-256",
    tr: b"IronCrypto-ic-ratchet-v1_TripleRatchet_SHA-256",
    message: b"IronCrypto-ic-ratchet-v1 message",
    header: b"IronCrypto-ic-ratchet-v1 header",
    ad: b"IronCrypto-ic-ratchet-v1 AD",
    transcript: b"IronCrypto-ic-ratchet-v1 transcript",
    base: b"IronCrypto-ic-ratchet-v1 base",
    binding: b"IronCrypto-ic-ratchet-v1 identity binding",
    prekey_signed: b"IronCrypto-ic-ratchet-v1 ec signed prekey",
    prekey_one_time: b"IronCrypto-ic-ratchet-v1 ec one-time prekey",
    prekey_kem: b"IronCrypto-ic-ratchet-v1 kem prekey",
    mailbox: b"IronCrypto-ic-ratchet-v1 mailbox key",
    sealed: b"IronCrypto-ic-ratchet-v1 sealed sender",
    state_session: b"IronCrypto-ic-ratchet-v1 state session",
    state_prekeys: b"IronCrypto-ic-ratchet-v1 state prekeys",
};

/// The CNSA 2.0 suite's strings. `pqxdh_info` names P-384 agreement with a
/// separate ECDSA P-384 identity, SHA-512 and ML-KEM-1024, in section 2.2's
/// `info_curve_hash_pqkem` form; the SPQR, Braid and Triple Ratchet strings
/// name SHA-512 as the specifications' examples name their hash.
pub const CNSA2_LABELS: Labels = Labels {
    pqxdh_info: b"IronCrypto-ic-ratchet-v1_P-384+ECDSA-P-384_SHA-512_ML-KEM-1024",
    split: b"IronCrypto-ic-ratchet-v1-cnsa2 split",
    dr_root: b"IronCrypto-ic-ratchet-v1-cnsa2 DR root",
    spqr: b"IronCrypto-ic-ratchet-v1-cnsa2_SPQR_ML-KEM-1024_SHA-512",
    braid: b"IronCrypto-ic-ratchet-v1-cnsa2_Braid_ML-KEM-1024_SHA-512",
    tr: b"IronCrypto-ic-ratchet-v1-cnsa2_TripleRatchet_SHA-512",
    message: b"IronCrypto-ic-ratchet-v1-cnsa2 message",
    header: b"IronCrypto-ic-ratchet-v1-cnsa2 header",
    ad: b"IronCrypto-ic-ratchet-v1-cnsa2 AD",
    transcript: b"IronCrypto-ic-ratchet-v1-cnsa2 transcript",
    base: b"IronCrypto-ic-ratchet-v1-cnsa2 base",
    binding: b"IronCrypto-ic-ratchet-v1-cnsa2 identity binding",
    prekey_signed: b"IronCrypto-ic-ratchet-v1-cnsa2 ec signed prekey",
    prekey_one_time: b"IronCrypto-ic-ratchet-v1-cnsa2 ec one-time prekey",
    prekey_kem: b"IronCrypto-ic-ratchet-v1-cnsa2 kem prekey",
    mailbox: b"IronCrypto-ic-ratchet-v1-cnsa2 mailbox key",
    sealed: b"IronCrypto-ic-ratchet-v1-cnsa2 sealed sender",
    state_session: b"IronCrypto-ic-ratchet-v1-cnsa2 state session",
    state_prekeys: b"IronCrypto-ic-ratchet-v1-cnsa2 state prekeys",
};

/// AEAD tag length (ChaCha20-Poly1305 and AES-256-GCM alike).
pub const TAG_LEN: usize = 16;
/// Length of the random salts ENCRYPT, HENCRYPT and the blobs carry.
pub const SALT_LEN: usize = 16;

/// The longest MAC or hash output: SHA-512's.
pub(crate) const MAX_HASH_LEN: usize = 64;

/// A MAC output, erased on drop; the first `suite.hash_len()` bytes are it.
pub(crate) type MacOut = Zeroizing<[u8; MAX_HASH_LEN]>;

/// HKDF with the suite's hash, the input key material given in pieces. The
/// pieces are joined in a buffer that is erased afterwards.
pub(crate) fn hkdf(
    suite: Suite,
    salt: &[u8],
    ikm: &[&[u8]],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<()> {
    let joined = SecretBytes::new(ikm.concat());
    let label = info.concat();
    let mut prk: MacOut = Zeroizing::new([0u8; MAX_HASH_LEN]);
    let prk = &mut prk[..suite.hash_len()];
    match suite {
        Suite::X25519 => {
            Hkdf::<HmacSha256>::extract(salt, &joined, prk)?;
            Hkdf::<HmacSha256>::expand(prk, &label, out)
        }
        Suite::Cnsa2 => {
            Hkdf::<HmacSha512>::extract(salt, &joined, prk)?;
            Hkdf::<HmacSha512>::expand(prk, &label, out)
        }
    }
}

fn hmac_with<M: Mac>(key: &[u8], parts: &[&[u8]], out: &mut MacOut) -> Result<()> {
    let mut mac = M::new(key)?;
    for part in parts {
        mac.update(part);
    }
    let tag = mac.finalize();
    let tag = tag.as_ref();
    out[..tag.len()].copy_from_slice(tag);
    Ok(())
}

/// HMAC with the suite's hash over the concatenation of `parts`; the first
/// `suite.hash_len()` bytes of the result are the tag.
pub(crate) fn hmac(suite: Suite, key: &[u8], parts: &[&[u8]]) -> Result<MacOut> {
    let mut out: MacOut = Zeroizing::new([0u8; MAX_HASH_LEN]);
    match suite {
        Suite::X25519 => hmac_with::<HmacSha256>(key, parts, &mut out)?,
        Suite::Cnsa2 => hmac_with::<HmacSha512>(key, parts, &mut out)?,
    }
    Ok(out)
}

/// The suite's hash over the concatenation of `parts`: SHA-256 or SHA-512.
pub(crate) fn hash(suite: Suite, parts: &[&[u8]]) -> Vec<u8> {
    use ic_core::traits::internal::Digest;
    fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = D::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().as_ref().to_vec()
    }
    match suite {
        Suite::X25519 => run::<ic_hash::Sha256>(parts),
        Suite::Cnsa2 => run::<ic_hash::Sha512>(parts),
    }
}

/// Split a buffer of 32-byte secrets into keys.
fn split<const N: usize>(buf: &Zeroizing<[u8; 128]>) -> [Key32; N] {
    core::array::from_fn(|i| {
        let mut k = key32();
        k.copy_from_slice(&buf[32 * i..32 * (i + 1)]);
        k
    })
}

/// PQXDH section 2.2: `KDF(KM)`, 32 bytes of HKDF with `F` (0xFF bytes,
/// [`Suite`]'s `f_len`) prepended to the key material, a zero salt of the
/// hash's length, and `info` -- here the protocol string followed by the
/// transcript hash (deviation 4).
pub(crate) fn pqxdh_kdf(suite: Suite, km: &[&[u8]], transcript_hash: &[u8]) -> Result<Key32> {
    let f = [0xffu8; 48];
    let mut ikm: Vec<&[u8]> = Vec::with_capacity(km.len() + 1);
    ikm.push(&f[..suite.f_len()]);
    ikm.extend_from_slice(km);
    let mut sk = key32();
    let zero = [0u8; MAX_HASH_LEN];
    hkdf(
        suite,
        &zero[..suite.hash_len()],
        &ikm,
        &[suite.labels().pqxdh_info, transcript_hash],
        &mut sk[..],
    )?;
    Ok(sk)
}

/// Double Ratchet section 7.1: `SK` expanded into `SK_ec`, `SK_scka`, and the
/// two initial header keys of section 4.4 (`shared_hka`, `shared_nhkb`).
///
/// For the X25519 suite, HKDF-Expand with `SK` as the PRK. For the CNSA suite
/// RFC 5869's Expand wants a PRK of SHA-512's 64 bytes and `SK` is 32 (PQXDH's
/// `KDF` output), so it is the full HKDF: zero salt, `SK` as input key
/// material, the same info.
pub(crate) fn split_sk(suite: Suite, sk: &Key32) -> Result<[Key32; 4]> {
    let mut buf = Zeroizing::new([0u8; 128]);
    match suite {
        Suite::X25519 => Hkdf::<HmacSha256>::expand(&sk[..], suite.labels().split, &mut buf[..])?,
        Suite::Cnsa2 => hkdf(
            suite,
            &[],
            &[&sk[..]],
            &[suite.labels().split],
            &mut buf[..],
        )?,
    }
    Ok(split::<4>(&buf))
}

/// Double Ratchet sections 4.2 and 7.2: `KDF_RK_HE(rk, dh_out)`, giving the
/// root key, a chain key and a next header key. HKDF with `rk` as salt and
/// `dh_out` as input; info is the protocol string followed by the
/// initiator-side and responder-side ratchet public keys (deviation 5).
pub(crate) fn kdf_rk_he(
    suite: Suite,
    rk: &Key32,
    dh_out: &[u8],
    initiator_pub: &[u8],
    responder_pub: &[u8],
) -> Result<[Key32; 3]> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        suite,
        &rk[..],
        &[dh_out],
        &[suite.labels().dr_root, initiator_pub, responder_pub],
        &mut buf[..96],
    )?;
    Ok(split::<3>(&buf))
}

/// Double Ratchet sections 3.1 and 7.2: `KDF_CK(ck)`, HMAC keyed by the chain
/// key, `0x01` for the message key and `0x02` for the next chain key. Returns
/// (next chain key, message key). Section 3.1 fixes both at 32 bytes, so
/// HMAC-SHA-512's output is cut to its first 32.
pub(crate) fn kdf_ck(suite: Suite, ck: &Key32) -> Result<(Key32, Key32)> {
    let mut next = key32();
    next.copy_from_slice(&hmac(suite, &ck[..], &[&[0x02]])?[..32]);
    let mut mk = key32();
    mk.copy_from_slice(&hmac(suite, &ck[..], &[&[0x01]])?[..32]);
    Ok((next, mk))
}

/// Double Ratchet sections 5.2 and 7.2: `KDF_SCKA_INIT(sk)`, HKDF with a zero
/// salt and info `SPQR_PROTOCOL_INFO || "Chain Start"`, 96 bytes: (root key,
/// A-to-B chain key, B-to-A chain key).
pub(crate) fn kdf_scka_init(suite: Suite, sk: &Key32) -> Result<[Key32; 3]> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        suite,
        &[0u8; 32],
        &[&sk[..]],
        &[suite.labels().spqr, b"Chain Start"],
        &mut buf[..96],
    )?;
    Ok(split::<3>(&buf))
}

/// Double Ratchet sections 5.2 and 7.2: `KDF_SCKA_RK(rk, scka_output)`, HKDF
/// with `rk` as salt and info `SPQR_PROTOCOL_INFO || "Chain Add Epoch"`, 96
/// bytes: (root key, A-to-B chain key, B-to-A chain key).
pub(crate) fn kdf_scka_rk(suite: Suite, rk: &Key32, scka_output: &Key32) -> Result<[Key32; 3]> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        suite,
        &rk[..],
        &[&scka_output[..]],
        &[suite.labels().spqr, b"Chain Add Epoch"],
        &mut buf[..96],
    )?;
    Ok(split::<3>(&buf))
}

/// Double Ratchet section 5.2: `KDF_SCKA_CK(ck, ctr)`. Section 7.2's printed
/// recommendation repeats `KDF_SCKA_INIT`'s inputs and uses neither `ck` nor
/// `ctr`; here: zero salt, `ck` as input, info `SPQR_PROTOCOL_INFO || "Chain
/// Next" || u32be(ctr)`, 64 bytes as (next chain key, message key).
pub(crate) fn kdf_scka_ck(suite: Suite, ck: &Key32, ctr: u32) -> Result<(Key32, Key32)> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        suite,
        &[0u8; 32],
        &[&ck[..]],
        &[suite.labels().spqr, b"Chain Next", &ctr.to_be_bytes()],
        &mut buf[..64],
    )?;
    let [next, mk] = split::<2>(&buf);
    Ok((next, mk))
}

/// Double Ratchet sections 6.3 and 7.2: `KDF_HYBRID(ec_mk, pq_mk)`, HKDF with
/// the SPQR message key as salt, the EC message key as input, and
/// `TR_PROTOCOL_INFO`, 32 bytes ("key length required by AEAD": both AEADs
/// take 32-byte keys).
pub(crate) fn kdf_hybrid(suite: Suite, ec_mk: &Key32, pq_mk: &Key32) -> Result<Key32> {
    let mut mk = key32();
    hkdf(
        suite,
        &pq_mk[..],
        &[&ec_mk[..]],
        &[suite.labels().tr],
        &mut mk[..],
    )?;
    Ok(mk)
}

/// ML-KEM Braid section 2.2: `KDF_AUTH(root_key, update_key, epoch)`, 64
/// bytes as (root key, MAC key).
pub(crate) fn kdf_auth(
    suite: Suite,
    root: &Key32,
    update: &Key32,
    epoch: u64,
) -> Result<(Key32, Key32)> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        suite,
        &root[..],
        &[&update[..]],
        &[
            suite.labels().braid,
            b":Authenticator Update",
            &epoch.to_be_bytes(),
        ],
        &mut buf[..64],
    )?;
    let [r, m] = split::<2>(&buf);
    Ok((r, m))
}

/// ML-KEM Braid section 2.2: `KDF_OK(shared_secret, epoch)`, 32 bytes, with a
/// zero salt of the hash's length.
pub(crate) fn kdf_ok(suite: Suite, shared_secret: &Key32, epoch: u64) -> Result<Key32> {
    let mut out = key32();
    let zero = [0u8; MAX_HASH_LEN];
    hkdf(
        suite,
        &zero[..suite.hash_len()],
        &[&shared_secret[..]],
        &[suite.labels().braid, b":SCKA Key", &epoch.to_be_bytes()],
        &mut out[..],
    )?;
    Ok(out)
}

/// ML-KEM Braid section 2.4: `MacHdr` (`what = b":ekheader"`) or `MacCt`
/// (`what = b":ciphertext"`): HMAC over `PROTOCOL_INFO || what ||
/// u64be(epoch) || data`, the full `MAC_SIZE` (32 or 64 bytes).
pub(crate) fn braid_mac(
    suite: Suite,
    mac_key: &Key32,
    what: &[u8],
    epoch: u64,
    data: &[u8],
) -> Result<Vec<u8>> {
    let tag = hmac(
        suite,
        &mac_key[..],
        &[suite.labels().braid, what, &epoch.to_be_bytes(), data],
    )?;
    Ok(tag[..suite.hash_len()].to_vec())
}

/// An AEAD key and nonce for one use, derived by HKDF from a secret and a
/// random salt under `info`.
fn one_use_key(
    suite: Suite,
    secret: &Key32,
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 44]>> {
    let mut out = Zeroizing::new([0u8; 44]);
    hkdf(suite, salt, &[&secret[..]], &[info], &mut out[..])?;
    Ok(out)
}

fn seal_with<A: Aead>(kn: &[u8; 44], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = A::new(&kn[..32])?;
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let mut tag = [0u8; TAG_LEN];
    cipher.seal_detached(&kn[32..44], aad, &mut out, &mut tag)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

fn open_with<A: Aead>(kn: &[u8; 44], aad: &[u8], sealed: &[u8]) -> Result<SecretBytes> {
    let cipher = A::new(&kn[..32])?;
    let (body, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let mut out = SecretBytes::from_slice(body);
    cipher.open_detached(&kn[32..44], aad, out.as_mut_slice_crate(), tag)?;
    Ok(out)
}

/// Seal `plaintext` with the suite's AEAD (ChaCha20-Poly1305 or AES-256-GCM,
/// each a 32-byte key and a 12-byte nonce) under a key and nonce derived from
/// `secret` and `salt`.
///
/// # The nonce here is protocol-dictated
///
/// This is the library's protocol-nonce path: a nonce passed by hand to
/// [`Aead::seal_detached`] rather than drawn by `ic_cipher::Sealer`. It is
/// legitimate only because the key it goes with is used once. Every caller
/// derives the key and the nonce together, from a secret that is itself
/// single-use (a message key) or from a long-lived secret and a fresh 128-bit
/// random salt (a header key, a state key, a KEM shared secret used once), so
/// no `(key, nonce)` pair can recur except by a salt collision, which at
/// `2^-128` per pair is the bound Double Ratchet section 4.2 asks for.
pub(crate) fn seal_once(
    suite: Suite,
    secret: &Key32,
    salt: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let kn = one_use_key(suite, secret, salt, info)?;
    match suite {
        Suite::X25519 => seal_with::<ChaCha20Poly1305>(&kn, aad, plaintext),
        Suite::Cnsa2 => seal_with::<Aes256Gcm>(&kn, aad, plaintext),
    }
}

/// Open what [`seal_once`] sealed. A wrong key, suite, salt, info, aad or any
/// changed byte gives `AuthenticationFailed` and no plaintext.
pub(crate) fn open_once(
    suite: Suite,
    secret: &Key32,
    salt: &[u8],
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes> {
    ensure!(
        sealed.len() >= TAG_LEN,
        AuthenticationFailed,
        "ic-ratchet: ciphertext shorter than its tag"
    );
    let kn = one_use_key(suite, secret, salt, info)?;
    match suite {
        Suite::X25519 => open_with::<ChaCha20Poly1305>(&kn, aad, sealed),
        Suite::Cnsa2 => open_with::<Aes256Gcm>(&kn, aad, sealed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open() {
        for suite in Suite::PREFERENCE {
            let l = suite.labels();
            let k = Zeroizing::new([7u8; 32]);
            let salt = [1u8; SALT_LEN];
            let c = seal_once(suite, &k, &salt, l.header, b"aad", b"hello").unwrap();
            assert_eq!(
                &*open_once(suite, &k, &salt, l.header, b"aad", &c).unwrap(),
                b"hello"
            );
            assert!(open_once(suite, &k, &salt, l.header, b"aaD", &c).is_err());
            assert!(open_once(suite, &k, &[2u8; SALT_LEN], l.header, b"aad", &c).is_err());
            assert!(open_once(suite, &k, &salt, l.message, b"aad", &c).is_err());
            for i in 0..c.len() {
                let mut bad = c.clone();
                bad[i] ^= 1;
                assert!(open_once(suite, &k, &salt, l.header, b"aad", &bad).is_err());
            }
            assert!(open_once(suite, &k, &salt, l.header, b"aad", &c[..10]).is_err());
        }
    }

    /// The other suite cannot open what one suite sealed, even with the same
    /// key, salt and info bytes.
    #[test]
    fn the_suites_do_not_open_each_other() {
        let k = Zeroizing::new([9u8; 32]);
        let salt = [3u8; SALT_LEN];
        let c = seal_once(Suite::Cnsa2, &k, &salt, b"info", b"", b"x").unwrap();
        assert!(open_once(Suite::X25519, &k, &salt, b"info", b"", &c).is_err());
        let c = seal_once(Suite::X25519, &k, &salt, b"info", b"", b"x").unwrap();
        assert!(open_once(Suite::Cnsa2, &k, &salt, b"info", b"", &c).is_err());
    }

    /// Every label differs between the suites.
    #[test]
    fn every_label_differs_between_the_suites() {
        let (a, b) = (&X25519_LABELS, &CNSA2_LABELS);
        let pairs = [
            (a.pqxdh_info, b.pqxdh_info),
            (a.split, b.split),
            (a.dr_root, b.dr_root),
            (a.spqr, b.spqr),
            (a.braid, b.braid),
            (a.tr, b.tr),
            (a.message, b.message),
            (a.header, b.header),
            (a.ad, b.ad),
            (a.transcript, b.transcript),
            (a.base, b.base),
            (a.binding, b.binding),
            (a.prekey_signed, b.prekey_signed),
            (a.prekey_one_time, b.prekey_one_time),
            (a.prekey_kem, b.prekey_kem),
            (a.mailbox, b.mailbox),
            (a.sealed, b.sealed),
            (a.state_session, b.state_session),
            (a.state_prekeys, b.state_prekeys),
        ];
        for (x, y) in pairs {
            assert_ne!(x, y);
            // PQXDH section 2.1: info is at least 8 bytes.
            assert!(x.len() >= 8 && y.len() >= 8);
        }
    }
}
