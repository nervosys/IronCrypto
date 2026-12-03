//! Device provisioning: moving an identity to a new device by QR code.
//!
//! IronCrypto's own construction:
//!
//! 1. The new device calls [`offer`]: an MLKEM1024-P384 key pair (the
//!    registry's recommendation for post-quantum key agreement) and a random
//!    16-byte channel id. Its QR code ([`ProvisioningOffer::qr`]) carries
//!    `version || SHA-384(ek) || channel id`, 65 bytes, a small code; the key
//!    itself goes to the relay under the channel id.
//! 2. The existing device scans the QR, fetches the key from the relay, and
//!    calls [`provision`], which refuses a key whose hash is not the QR's,
//!    encapsulates, and seals the [`ProvisioningPayload`] under a key and nonce
//!    derived from the shared secret and the transcript.
//! 3. Both derive an eight-digit [`ConfirmationCode`] from the shared secret
//!    and transcript. The existing device shows it; the new device shows it
//!    after [`ProvisioningSecret::open`]. The user confirms they match before
//!    the new device uses the identity.
//!
//! Whoever photographs the QR cannot substitute the key (the hash), cannot
//! read the payload (only the new device can decapsulate), and cannot make the
//! new device show the existing device's code without finding an
//! encapsulation whose code collides with it, about `2^26.6` tries, during the
//! user's comparison.
//!
//! The channel uses the CNSA 2.0 suite's primitives whatever the suite of the
//! identity it carries: MLKEM1024-P384, SHA-384 for the QR's key hash (CNSA
//! 2.0's preferred hash), HKDF-SHA-512 and AES-256-GCM. Version 1 used
//! SHA3-256, HKDF-SHA-256 and ChaCha20-Poly1305; it is no longer read. The
//! MLKEM1024-P384 combiner itself is SHA3-256 (see [`crate::sealed`] on D4).

use crate::kdf::{hkdf, open_once, seal_once};
use crate::prekey::DeviceId;
use crate::suite::Suite;
use crate::wire::{Key32, Reader, SecretBytes, Writer};
use alloc::vec::Vec;
use ic_core::traits::internal::Digest;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroizing};
use ic_hash::Sha384;
use ic_hpke::mlkem1024_p384 as kem;

const INFO: &[u8] = b"IronCrypto-ic-ratchet-v1 provisioning";
const CONFIRM_INFO: &[u8] = b"IronCrypto-ic-ratchet-v1 provisioning confirmation";
/// Version 2: SHA-384, HKDF-SHA-512 and AES-256-GCM.
const VERSION: u8 = 2;
/// The channel's primitives: the CNSA suite's.
const CHANNEL: Suite = Suite::Cnsa2;
/// Length of the QR's key hash (SHA-384).
const HASH_LEN: usize = 48;
/// Length of the QR payload.
pub const QR_LEN: usize = 1 + HASH_LEN + 16;

fn hash(ek: &[u8]) -> [u8; HASH_LEN] {
    let mut h = Sha384::new();
    h.update(ek);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(h.finalize().as_ref());
    out
}

/// What the existing device sends: the identity's secret as its key holder
/// exports it, the id the new device is to use, and the app's own data
/// (account id, profile key).
pub struct ProvisioningPayload {
    /// The identity's private keys, in the holder's export format (for a
    /// `SoftwareIdentity`, `export_secret`'s output, which starts with its
    /// suite code).
    pub identity_secret: SecretBytes,
    /// The device id assigned to the new device.
    pub device: DeviceId,
    /// Opaque app data.
    pub app_data: SecretBytes,
}

impl core::fmt::Debug for ProvisioningPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvisioningPayload")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

/// Eight decimal digits both devices show.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConfirmationCode([u8; 8]);

impl ConfirmationCode {
    /// The digits, as ASCII.
    pub fn digits(&self) -> &[u8; 8] {
        &self.0
    }

    /// Constant-time comparison with what the user typed or the other device
    /// shows.
    pub fn matches(&self, other: &[u8]) -> bool {
        ic_core::ct::verify(&self.0, other)
    }
}

/// The new device's offer: its key and channel id.
#[derive(Clone)]
pub struct ProvisioningOffer {
    ek: Vec<u8>,
    channel: [u8; 16],
}

impl core::fmt::Debug for ProvisioningOffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvisioningOffer").finish_non_exhaustive()
    }
}

impl ProvisioningOffer {
    /// The QR code's payload: `version || SHA-384(ek) || channel id`.
    pub fn qr(&self) -> [u8; QR_LEN] {
        let mut out = [0u8; QR_LEN];
        out[0] = VERSION;
        out[1..1 + HASH_LEN].copy_from_slice(&hash(&self.ek));
        out[1 + HASH_LEN..].copy_from_slice(&self.channel);
        out
    }

    /// The key to upload to the relay under [`Self::channel`].
    pub fn key_bytes(&self) -> &[u8] {
        &self.ek
    }

    /// The channel id.
    pub fn channel(&self) -> &[u8; 16] {
        &self.channel
    }
}

/// The new device's secret half, kept until the provisioning message comes.
pub struct ProvisioningSecret {
    sk: Zeroizing<[u8; kem::DECAPS_KEY_LEN]>,
    offer: ProvisioningOffer,
}

impl core::fmt::Debug for ProvisioningSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProvisioningSecret(..)")
    }
}

/// On the new device: a fresh offer and the secret to open the answer with.
pub fn offer(rng: &mut dyn RandomSource) -> Result<(ProvisioningSecret, ProvisioningOffer)> {
    let mut sk = Zeroizing::new([0u8; kem::DECAPS_KEY_LEN]);
    let mut ek = [0u8; kem::ENCAPS_KEY_LEN];
    kem::generate_key_pair(rng, &mut sk, &mut ek)?;
    let mut channel = [0u8; 16];
    rng.fill(&mut channel)?;
    let offer = ProvisioningOffer {
        ek: ek.to_vec(),
        channel,
    };
    Ok((
        ProvisioningSecret {
            sk,
            offer: offer.clone(),
        },
        offer,
    ))
}

/// Key and nonce info and the confirmation code, from the transcript.
fn transcript(qr: &[u8; QR_LEN], ct: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(INFO).raw(qr).raw(ct);
    w.into_vec()
}

fn confirmation(ss: &Key32, transcript: &[u8]) -> Result<ConfirmationCode> {
    let mut wide = Zeroizing::new([0u8; 8]);
    hkdf(
        CHANNEL,
        &[],
        &[&ss[..]],
        &[CONFIRM_INFO, transcript],
        &mut wide[..],
    )?;
    let mut v = u64::from_be_bytes(*wide) % 100_000_000;
    let mut digits = [b'0'; 8];
    for d in digits.iter_mut().rev() {
        *d = b'0' + (v % 10) as u8;
        v /= 10;
    }
    Ok(ConfirmationCode(digits))
}

fn encode_payload(p: &ProvisioningPayload) -> SecretBytes {
    let mut w = Writer::new();
    w.var(&p.identity_secret)
        .u32(p.device.get())
        .var(&p.app_data);
    w.into_secret()
}

/// On the existing device: answer the scanned QR, given the key fetched from
/// the relay. Returns the message to send back over the relay and the code to
/// show.
pub fn provision(
    qr: &[u8],
    offered_key: &[u8],
    payload: &ProvisioningPayload,
    rng: &mut dyn RandomSource,
) -> Result<(Vec<u8>, ConfirmationCode)> {
    ensure!(
        qr.len() == QR_LEN && qr[0] == VERSION,
        MalformedEncoding,
        "ic-ratchet: provisioning QR"
    );
    ensure!(
        offered_key.len() == kem::ENCAPS_KEY_LEN,
        MalformedEncoding,
        "ic-ratchet: provisioning key length"
    );
    ensure!(
        ic_core::ct::verify(&hash(offered_key), &qr[1..1 + HASH_LEN]),
        AuthenticationFailed,
        "ic-ratchet: provisioning key does not match the QR"
    );
    let mut qr_arr = [0u8; QR_LEN];
    qr_arr.copy_from_slice(qr);
    let mut ek = [0u8; kem::ENCAPS_KEY_LEN];
    ek.copy_from_slice(offered_key);
    let mut ct = [0u8; kem::CIPHERTEXT_LEN];
    let mut ss: Key32 = Zeroizing::new([0u8; 32]);
    kem::encapsulate(rng, &ek, &mut ct, &mut ss)?;
    let t = transcript(&qr_arr, &ct);
    let mut w = Writer::new();
    w.u8(VERSION).raw(&ct);
    let head = w.into_vec();
    let sealed = seal_once(CHANNEL, &ss, &[], &t, &head, &encode_payload(payload))?;
    let mut message = head;
    message.extend_from_slice(&sealed);
    Ok((message, confirmation(&ss, &t)?))
}

impl ProvisioningSecret {
    /// On the new device: open the existing device's message. Show the code
    /// and use the payload only once the user confirms it matches.
    pub fn open(self, message: &[u8]) -> Result<(ProvisioningPayload, ConfirmationCode)> {
        let mut r = Reader::new(message);
        ensure!(
            r.u8()? == VERSION,
            Unsupported,
            "ic-ratchet: provisioning version"
        );
        let ct: [u8; kem::CIPHERTEXT_LEN] = r.array()?;
        let mut ss: Key32 = Zeroizing::new([0u8; 32]);
        kem::decapsulate(&self.sk, &ct, &mut ss)?;
        let t = transcript(&self.offer.qr(), &ct);
        let body = open_once(
            CHANNEL,
            &ss,
            &[],
            &t,
            &message[..1 + kem::CIPHERTEXT_LEN],
            r.rest(),
        )?;
        let mut p = Reader::new(&body);
        let identity_secret = SecretBytes::from_slice(p.var()?);
        let device = DeviceId::read(&mut p)?;
        let app_data = SecretBytes::from_slice(p.var()?);
        p.finish()?;
        Ok((
            ProvisioningPayload {
                identity_secret,
                device,
                app_data,
            },
            confirmation(&ss, &t)?,
        ))
    }
}
