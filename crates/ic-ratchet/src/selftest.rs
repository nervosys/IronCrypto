//! The conditional self-tests' body, run once per suite: `Session::self_test`
//! for the X25519 suite and `suite::Cnsa2::self_test` for the CNSA 2.0
//! suite.

use crate::kdf::{self, hmac};
use crate::suite::Suite;
use crate::wire::Key32;
use crate::{DeviceId, PrekeyStore, Session, SoftwareIdentity, StateKey};
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroizing};

/// A deterministic random source: the suite's HMAC of a counter under a
/// fixed key. For the self-test only.
struct Counter {
    suite: Suite,
    key: [u8; 32],
    n: u64,
}

impl RandomSource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for chunk in out.chunks_mut(32) {
            let block = hmac(self.suite, &self.key, &[&self.n.to_be_bytes()])?;
            self.n += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

/// RFC 5869 HKDF with the suite's HMAC, from HMAC alone, written
/// independently of `ic_kdf::Hkdf`, for up to 128 bytes of output.
fn rfc5869(suite: Suite, salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let l = suite.hash_len();
    let zeros = [0u8; 64];
    let salt = if salt.is_empty() { &zeros[..l] } else { salt };
    let prk = hmac(suite, salt, &[ikm])?;
    let prk = &prk[..l];
    let mut okm = Zeroizing::new([0u8; 128]);
    let mut t: Zeroizing<[u8; 64]> = Zeroizing::new([0u8; 64]);
    let mut t_len = 0usize;
    let mut i = 0u8;
    while (i as usize) * l < out.len() {
        i += 1;
        let next = hmac(suite, prk, &[&t[..t_len], info, &[i]])?;
        t[..l].copy_from_slice(&next[..l]);
        t_len = l;
        let at = (i as usize - 1) * l;
        ensure!(at + l <= okm.len(), Internal, "self-test length");
        okm[at..at + l].copy_from_slice(&t[..l]);
    }
    out.copy_from_slice(&okm[..out.len()]);
    Ok(())
}

pub(crate) fn run(suite: Suite) -> Result<()> {
    let labels = suite.labels();
    // KDF_HYBRID and KDF_SCKA_CK against the transcription.
    let ec: Key32 = Zeroizing::new([0x11; 32]);
    let pq: Key32 = Zeroizing::new([0x22; 32]);
    let mut want = [0u8; 32];
    rfc5869(suite, &pq[..], &ec[..], labels.tr, &mut want)?;
    ensure!(
        ic_core::ct::verify(&kdf::kdf_hybrid(suite, &ec, &pq)?[..], &want),
        SelfTestFailed,
        "KDF_HYBRID"
    );
    let mut info = alloc::vec::Vec::new();
    info.extend_from_slice(labels.spqr);
    info.extend_from_slice(b"Chain Next");
    info.extend_from_slice(&7u32.to_be_bytes());
    let mut want = [0u8; 64];
    // KDF_SCKA_CK's salt is the 32 zero bytes the specification prints.
    rfc5869(suite, &[0u8; 32], &ec[..], &info, &mut want)?;
    let (next, mk) = kdf::kdf_scka_ck(suite, &ec, 7)?;
    ensure!(
        ic_core::ct::verify(&next[..], &want[..32]) && ic_core::ct::verify(&mk[..], &want[32..]),
        SelfTestFailed,
        "KDF_SCKA_CK"
    );

    // A whole session.
    let mut rng = Counter {
        suite,
        key: [0x5a; 32],
        n: 0,
    };
    let key = StateKey::new(&[0x77; 32]);
    let alice_keys = SoftwareIdentity::generate_suite(suite, &mut rng)?;
    let bob_keys = SoftwareIdentity::generate_suite(suite, &mut rng)?;
    let alice = alice_keys.identity(&mut rng)?;
    let bob = bob_keys.identity(&mut rng)?;
    let mut store = PrekeyStore::with_suite(suite, DeviceId::new(1)?);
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
    ensure!(b.suite() == suite, SelfTestFailed, "session suite");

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
