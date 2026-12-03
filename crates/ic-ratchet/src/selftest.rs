//! The conditional self-test's body; see `Session::self_test`.

use crate::kdf::{self, hmac};
use crate::wire::Key32;
use crate::{DeviceId, PrekeyStore, Session, SoftwareIdentity, StateKey};
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroizing};

/// A deterministic random source: HMAC-SHA256 of a counter under a fixed
/// key. For the self-test only.
struct Counter {
    key: [u8; 32],
    n: u64,
}

impl RandomSource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for chunk in out.chunks_mut(32) {
            let block = hmac(&self.key, &[&self.n.to_be_bytes()])?;
            self.n += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

/// RFC 5869 HKDF-SHA256 from HMAC alone, written independently of
/// `ic_kdf::Hkdf`, for one or two output blocks.
fn rfc5869(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let salt = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    let prk = hmac(salt, &[ikm])?;
    let t1 = hmac(&prk, &[info, &[1]])?;
    let t2 = hmac(&prk, &[&t1, info, &[2]])?;
    let mut both = [0u8; 64];
    both[..32].copy_from_slice(&t1);
    both[32..].copy_from_slice(&t2);
    ensure!(out.len() <= 64, Internal, "self-test length");
    out.copy_from_slice(&both[..out.len()]);
    Ok(())
}

pub(crate) fn run() -> Result<()> {
    // KDF_HYBRID and KDF_SCKA_CK against the transcription.
    let ec: Key32 = Zeroizing::new([0x11; 32]);
    let pq: Key32 = Zeroizing::new([0x22; 32]);
    let mut want = [0u8; 32];
    rfc5869(&pq[..], &ec[..], kdf::TR_PROTOCOL_INFO, &mut want)?;
    ensure!(
        ic_core::ct::verify(&kdf::kdf_hybrid(&ec, &pq)?[..], &want),
        SelfTestFailed,
        "KDF_HYBRID"
    );
    let mut info = alloc::vec::Vec::new();
    info.extend_from_slice(kdf::SPQR_PROTOCOL_INFO);
    info.extend_from_slice(b"Chain Next");
    info.extend_from_slice(&7u32.to_be_bytes());
    let mut want = [0u8; 64];
    rfc5869(&[], &ec[..], &info, &mut want)?;
    let (next, mk) = kdf::kdf_scka_ck(&ec, 7)?;
    ensure!(
        ic_core::ct::verify(&next[..], &want[..32]) && ic_core::ct::verify(&mk[..], &want[32..]),
        SelfTestFailed,
        "KDF_SCKA_CK"
    );

    // A whole session.
    let mut rng = Counter {
        key: [0x5a; 32],
        n: 0,
    };
    let key = StateKey::new(&[0x77; 32]);
    let alice_keys = SoftwareIdentity::generate(&mut rng)?;
    let bob_keys = SoftwareIdentity::generate(&mut rng)?;
    let alice = alice_keys.identity(&mut rng)?;
    let bob = bob_keys.identity(&mut rng)?;
    let mut store = PrekeyStore::new(DeviceId::new(1)?);
    store.generate_signed_prekey(&bob, &mut rng)?;
    store.generate_one_time_prekeys(&bob, 1, &mut rng)?;
    store.generate_kem_prekeys(&bob, 1, &mut rng)?;
    store.generate_last_resort_kem_prekey(&bob, &mut rng)?;
    let bundle = store.bundle(bob.public(), true)?;

    let ok = |_: &[u8]| -> core::result::Result<(), ()> { Ok(()) };
    let fail = |_| ic_core::err!(SelfTestFailed, "commit");
    let mut a = Session::initiate(&alice, DeviceId::new(2)?, &bundle, &mut rng)?;
    let first = a
        .encrypt(b"self-test", &mut rng)?
        .commit(&key, ok)
        .map_err(fail)?;

    let mut tampered = first.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    ensure!(
        Session::accept(&bob, &mut store, &tampered, &mut rng).is_err(),
        SelfTestFailed,
        "tampered initial message accepted"
    );
    let (mut b, text) = Session::accept(&bob, &mut store, &first, &mut rng)?
        .commit(&key, |_, _| -> core::result::Result<(), ()> { Ok(()) })
        .map_err(fail)?;
    ensure!(&*text == b"self-test", SelfTestFailed, "first message");

    let reply = b
        .encrypt(b"reply", &mut rng)?
        .commit(&key, ok)
        .map_err(fail)?;
    let text = a
        .decrypt(&reply, &mut rng)?
        .commit(&key, ok)
        .map_err(fail)?;
    ensure!(&*text == b"reply", SelfTestFailed, "reply");
    ensure!(
        a.decrypt(&reply, &mut rng).is_err(),
        SelfTestFailed,
        "replay accepted"
    );
    Ok(())
}
