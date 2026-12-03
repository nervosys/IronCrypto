//! Every key derivation in the protocol, one function per function the
//! specifications name, and the AEAD calls with protocol-dictated nonces.
//!
//! The names follow the documents: PQXDH revision 3 section 2.2 (`KDF`), the
//! Double Ratchet revision 4 sections 3.1, 4.2, 5.2, 6.3 and 7.2 (`KDF_RK`,
//! `KDF_RK_HE`, `KDF_CK`, `KDF_SCKA_INIT`, `KDF_SCKA_RK`, `KDF_SCKA_CK`,
//! `KDF_HYBRID`, `ENCRYPT`, `HENCRYPT`), and the ML-KEM Braid revision 1
//! section 2.2 (`KDF_AUTH`, `KDF_OK`) and 2.4 (`MacHdr`, `MacCt`). The tests in
//! `tests/transcription.rs` recompute each from the specification text with
//! HMAC alone and compare.

use crate::wire::{key32, Key32, SecretBytes};
use alloc::vec::Vec;
use ic_cipher::ChaCha20Poly1305;
use ic_core::traits::internal::Mac;
use ic_core::traits::Aead;
use ic_core::{ensure, Result, Zeroizing};
use ic_kdf::Hkdf;
use ic_mac::HmacSha256;

/// PQXDH's `info`, in section 2.2's `info_curve_hash_pqkem` form. The curve
/// field says X25519 agreement with a separate Ed25519 identity, which is the
/// deviation from Signal's PQXDH (no XEdDSA).
pub const PQXDH_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1_X25519+Ed25519_SHA-256_ML-KEM-1024";
/// Expanding PQXDH's `SK` into the Triple Ratchet's four initial secrets.
pub const SPLIT_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1 split";
/// `KDF_RK_HE`'s info prefix; the two ratchet public keys follow, in role order.
pub const DR_ROOT_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1 DR root";
/// `SPQR_PROTOCOL_INFO`.
pub const SPQR_PROTOCOL_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1_SPQR_ML-KEM-1024_SHA-256";
/// The ML-KEM Braid's `PROTOCOL_INFO`.
pub const BRAID_PROTOCOL_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1_Braid_ML-KEM-1024_SHA-256";
/// `TR_PROTOCOL_INFO`.
pub const TR_PROTOCOL_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1_TripleRatchet_SHA-256";
/// ENCRYPT's key-and-nonce derivation.
pub const MESSAGE_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1 message";
/// HENCRYPT's key-and-nonce derivation.
pub const HEADER_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1 header";
/// The associated data's leading label.
pub const AD_LABEL: &[u8] = b"IronCrypto-ic-ratchet-v1 AD";

/// AEAD tag length (ChaCha20-Poly1305).
pub const TAG_LEN: usize = 16;
/// Length of the random salts ENCRYPT, HENCRYPT and the blobs carry.
pub const SALT_LEN: usize = 16;

/// HKDF-SHA256 with the input key material given in pieces. The pieces are
/// joined in a buffer that is erased afterwards.
pub(crate) fn hkdf(salt: &[u8], ikm: &[&[u8]], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let mut joined = Vec::new();
    for part in ikm {
        joined.extend_from_slice(part);
    }
    let joined = SecretBytes::new(joined);
    let mut prk = key32();
    Hkdf::<HmacSha256>::extract(salt, &joined, &mut prk[..])?;
    let mut label = Vec::new();
    for part in info {
        label.extend_from_slice(part);
    }
    Hkdf::<HmacSha256>::expand(&prk[..], &label, out)
}

/// HMAC-SHA256 over the concatenation of `parts`.
pub(crate) fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32]> {
    let mut mac = HmacSha256::new(key)?;
    for part in parts {
        mac.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(mac.finalize().as_ref());
    Ok(out)
}

/// Split a buffer of 32-byte secrets into keys, erasing the buffer.
fn split<const N: usize>(buf: &Zeroizing<[u8; 128]>) -> [Key32; N] {
    core::array::from_fn(|i| {
        let mut k = key32();
        k.copy_from_slice(&buf[32 * i..32 * (i + 1)]);
        k
    })
}

/// PQXDH section 2.2: `KDF(KM)`, 32 bytes of HKDF with `F = 0xFF * 32`
/// prepended to the key material, a zero salt, and `info` -- here the
/// protocol string followed by the transcript hash (deviation 4).
pub(crate) fn pqxdh_kdf(km: &[&[u8]], transcript_hash: &[u8; 32]) -> Result<Key32> {
    let f = [0xffu8; 32];
    let mut ikm: Vec<&[u8]> = Vec::with_capacity(km.len() + 1);
    ikm.push(&f);
    ikm.extend_from_slice(km);
    let mut sk = key32();
    hkdf(
        &[0u8; 32],
        &ikm,
        &[PQXDH_INFO, transcript_hash],
        &mut sk[..],
    )?;
    Ok(sk)
}

/// Double Ratchet section 7.1: `SK` expanded into `SK_ec`, `SK_scka`, and the
/// two initial header keys of section 4.4 (`shared_hka`, `shared_nhkb`).
pub(crate) fn split_sk(sk: &Key32) -> Result<[Key32; 4]> {
    let mut buf = Zeroizing::new([0u8; 128]);
    Hkdf::<HmacSha256>::expand(&sk[..], SPLIT_INFO, &mut buf[..])?;
    Ok(split::<4>(&buf))
}

/// Double Ratchet sections 4.2 and 7.2: `KDF_RK_HE(rk, dh_out)`, giving the
/// root key, a chain key and a next header key. HKDF with `rk` as salt and
/// `dh_out` as input; info is the protocol string followed by the
/// initiator-side and responder-side ratchet public keys (deviation 5).
pub(crate) fn kdf_rk_he(
    rk: &Key32,
    dh_out: &Key32,
    initiator_pub: &[u8; 32],
    responder_pub: &[u8; 32],
) -> Result<[Key32; 3]> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        &rk[..],
        &[&dh_out[..]],
        &[DR_ROOT_INFO, initiator_pub, responder_pub],
        &mut buf[..96],
    )?;
    Ok(split::<3>(&buf))
}

/// Double Ratchet sections 3.1 and 7.2: `KDF_CK(ck)`, HMAC-SHA256 keyed by
/// the chain key, `0x01` for the message key and `0x02` for the next chain
/// key. Returns (next chain key, message key).
pub(crate) fn kdf_ck(ck: &Key32) -> Result<(Key32, Key32)> {
    let next = Zeroizing::new(hmac(&ck[..], &[&[0x02]])?);
    let mk = Zeroizing::new(hmac(&ck[..], &[&[0x01]])?);
    Ok((next, mk))
}

/// Double Ratchet sections 5.2 and 7.2: `KDF_SCKA_INIT(sk)`, HKDF with a zero
/// salt and info `SPQR_PROTOCOL_INFO || "Chain Start"`, 96 bytes: (root key,
/// A-to-B chain key, B-to-A chain key).
pub(crate) fn kdf_scka_init(sk: &Key32) -> Result<[Key32; 3]> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        &[0u8; 32],
        &[&sk[..]],
        &[SPQR_PROTOCOL_INFO, b"Chain Start"],
        &mut buf[..96],
    )?;
    Ok(split::<3>(&buf))
}

/// Double Ratchet sections 5.2 and 7.2: `KDF_SCKA_RK(rk, scka_output)`, HKDF
/// with `rk` as salt and info `SPQR_PROTOCOL_INFO || "Chain Add Epoch"`, 96
/// bytes: (root key, A-to-B chain key, B-to-A chain key).
pub(crate) fn kdf_scka_rk(rk: &Key32, scka_output: &Key32) -> Result<[Key32; 3]> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        &rk[..],
        &[&scka_output[..]],
        &[SPQR_PROTOCOL_INFO, b"Chain Add Epoch"],
        &mut buf[..96],
    )?;
    Ok(split::<3>(&buf))
}

/// Double Ratchet section 5.2: `KDF_SCKA_CK(ck, ctr)`. Section 7.2's printed
/// recommendation repeats `KDF_SCKA_INIT`'s inputs and uses neither `ck` nor
/// `ctr`; here: zero salt, `ck` as input, info `SPQR_PROTOCOL_INFO || "Chain
/// Next" || u32be(ctr)`, 64 bytes as (next chain key, message key).
pub(crate) fn kdf_scka_ck(ck: &Key32, ctr: u32) -> Result<(Key32, Key32)> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        &[0u8; 32],
        &[&ck[..]],
        &[SPQR_PROTOCOL_INFO, b"Chain Next", &ctr.to_be_bytes()],
        &mut buf[..64],
    )?;
    let [next, mk] = split::<2>(&buf);
    Ok((next, mk))
}

/// Double Ratchet sections 6.3 and 7.2: `KDF_HYBRID(ec_mk, pq_mk)`, HKDF with
/// the SPQR message key as salt, the EC message key as input, and
/// `TR_PROTOCOL_INFO`, 32 bytes.
pub(crate) fn kdf_hybrid(ec_mk: &Key32, pq_mk: &Key32) -> Result<Key32> {
    let mut mk = key32();
    hkdf(&pq_mk[..], &[&ec_mk[..]], &[TR_PROTOCOL_INFO], &mut mk[..])?;
    Ok(mk)
}

/// ML-KEM Braid section 2.2: `KDF_AUTH(root_key, update_key, epoch)`, 64
/// bytes as (root key, MAC key).
pub(crate) fn kdf_auth(root: &Key32, update: &Key32, epoch: u64) -> Result<(Key32, Key32)> {
    let mut buf = Zeroizing::new([0u8; 128]);
    hkdf(
        &root[..],
        &[&update[..]],
        &[
            BRAID_PROTOCOL_INFO,
            b":Authenticator Update",
            &epoch.to_be_bytes(),
        ],
        &mut buf[..64],
    )?;
    let [r, m] = split::<2>(&buf);
    Ok((r, m))
}

/// ML-KEM Braid section 2.2: `KDF_OK(shared_secret, epoch)`, 32 bytes.
pub(crate) fn kdf_ok(shared_secret: &Key32, epoch: u64) -> Result<Key32> {
    let mut out = key32();
    hkdf(
        &[0u8; 32],
        &[&shared_secret[..]],
        &[BRAID_PROTOCOL_INFO, b":SCKA Key", &epoch.to_be_bytes()],
        &mut out[..],
    )?;
    Ok(out)
}

/// ML-KEM Braid section 2.4: `MacHdr` (`what = b":ekheader"`) or `MacCt`
/// (`what = b":ciphertext"`): HMAC-SHA256 over `PROTOCOL_INFO || what ||
/// u64be(epoch) || data`.
pub(crate) fn braid_mac(mac_key: &Key32, what: &[u8], epoch: u64, data: &[u8]) -> Result<[u8; 32]> {
    hmac(
        &mac_key[..],
        &[BRAID_PROTOCOL_INFO, what, &epoch.to_be_bytes(), data],
    )
}

/// A ChaCha20-Poly1305 key and nonce for one use, derived by HKDF from a
/// secret and a random salt under `info`.
fn one_use_key(secret: &Key32, salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 44]>> {
    let mut out = Zeroizing::new([0u8; 44]);
    hkdf(salt, &[&secret[..]], &[info], &mut out[..])?;
    Ok(out)
}

/// Seal `plaintext` under a key and nonce derived from `secret` and `salt`.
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
    secret: &Key32,
    salt: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let kn = one_use_key(secret, salt, info)?;
    let cipher = ChaCha20Poly1305::new(&kn[..32])?;
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let mut tag = [0u8; TAG_LEN];
    cipher.seal_detached(&kn[32..44], aad, &mut out, &mut tag)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Open what [`seal_once`] sealed. A wrong key, salt, info, aad or any changed
/// byte gives `AuthenticationFailed` and no plaintext.
pub(crate) fn open_once(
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
    let kn = one_use_key(secret, salt, info)?;
    let cipher = ChaCha20Poly1305::new(&kn[..32])?;
    let (body, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let mut out = SecretBytes::from_slice(body);
    cipher.open_detached(&kn[32..44], aad, out.as_mut_slice_crate(), tag)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open() {
        let k = Zeroizing::new([7u8; 32]);
        let salt = [1u8; SALT_LEN];
        let c = seal_once(&k, &salt, HEADER_INFO, b"aad", b"hello").unwrap();
        assert_eq!(
            &*open_once(&k, &salt, HEADER_INFO, b"aad", &c).unwrap(),
            b"hello"
        );
        assert!(open_once(&k, &salt, HEADER_INFO, b"aaD", &c).is_err());
        assert!(open_once(&k, &[2u8; SALT_LEN], HEADER_INFO, b"aad", &c).is_err());
        assert!(open_once(&k, &salt, MESSAGE_INFO, b"aad", &c).is_err());
        for i in 0..c.len() {
            let mut bad = c.clone();
            bad[i] ^= 1;
            assert!(open_once(&k, &salt, HEADER_INFO, b"aad", &bad).is_err());
        }
        assert!(open_once(&k, &salt, HEADER_INFO, b"aad", &c[..10]).is_err());
    }
}
