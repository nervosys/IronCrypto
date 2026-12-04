//! Property tests for ic-ratchet sessions. No published vectors exist for
//! PQXDH, the Triple Ratchet or the ML-KEM Braid; the key derivations are
//! checked against an independent transcription in `src/transcription.rs`.
//! These tests check behaviour: delivery in and out of order, the skip bound,
//! replay and tamper refusal, prekey handling, state blobs, the commit
//! discipline, multiple devices, sealed sender, provisioning and safety
//! numbers.

#![cfg(not(ic_approved_only))]

use ic_core::traits::SelfTest;
use ic_drbg::Rng;
use ic_ratchet::provision;
use ic_ratchet::sealed;
use ic_ratchet::{
    classify, safety_number, CommitError, DeviceId, EnvelopeKind, IdentityPublic, PrekeyBundle,
    PrekeyStore, Session, SoftwareIdentity, StateKey, MAX_SKIP,
};

fn ok1(_: &[u8]) -> Result<(), ()> {
    Ok(())
}

fn ok2(_: &[u8], _: &[u8]) -> Result<(), ()> {
    Ok(())
}

fn dev(n: u32) -> DeviceId {
    DeviceId::new(n).unwrap()
}

struct World {
    rng: Rng,
    key: StateKey,
    alice: SoftwareIdentity,
    bob: SoftwareIdentity,
    store: PrekeyStore,
}

impl World {
    fn new() -> Self {
        let mut rng = Rng::from_os().unwrap();
        let key = StateKey::generate(&mut rng).unwrap();
        let alice = SoftwareIdentity::generate(&mut rng).unwrap();
        let bob = SoftwareIdentity::generate(&mut rng).unwrap();
        let mut store = PrekeyStore::new(dev(1));
        {
            let id = bob.identity(&mut rng).unwrap();
            store.generate_signed_prekey(&id, &mut rng).unwrap();
            store.generate_one_time_prekeys(&id, 4, &mut rng).unwrap();
            store.generate_kem_prekeys(&id, 4, &mut rng).unwrap();
            store
                .generate_last_resort_kem_prekey(&id, &mut rng)
                .unwrap();
            store.generate_mailbox_key(&id, &mut rng).unwrap();
        }
        World {
            rng,
            key,
            alice,
            bob,
            store,
        }
    }

    fn bob_public(&mut self) -> IdentityPublic {
        self.bob.identity(&mut self.rng).unwrap().public().clone()
    }

    fn alice_public(&mut self) -> IdentityPublic {
        self.alice.identity(&mut self.rng).unwrap().public().clone()
    }

    fn bundle(&mut self, with_one_time: bool) -> PrekeyBundle {
        let bob = self.bob_public();
        self.store.bundle(&bob, with_one_time).unwrap()
    }

    fn initiate(&mut self, bundle: &PrekeyBundle) -> Session {
        let alice = self.alice.identity(&mut self.rng).unwrap();
        Session::initiate(&alice, dev(1), bundle, &mut self.rng).unwrap()
    }

    fn accept(&mut self, envelope: &[u8]) -> ic_core::Result<(Session, Vec<u8>)> {
        let bob = self.bob.identity(&mut self.rng).unwrap();
        let pending = Session::accept(&bob, &mut self.store, envelope, &mut self.rng)?;
        let (s, p) = pending.commit(&self.key, ok2).unwrap();
        Ok((s, p.to_vec()))
    }

    fn send(&mut self, s: &mut Session, m: &[u8]) -> Vec<u8> {
        s.encrypt(m, &mut self.rng)
            .unwrap()
            .commit(&self.key, ok1)
            .unwrap()
    }

    fn recv(&mut self, s: &mut Session, e: &[u8]) -> ic_core::Result<Vec<u8>> {
        let p = s.decrypt(e, &mut self.rng)?;
        Ok(p.commit(&self.key, ok1).unwrap().to_vec())
    }

    /// An established pair: Alice's first message accepted, Bob's reply read.
    fn pair(&mut self) -> (Session, Session) {
        let bundle = self.bundle(true);
        let mut a = self.initiate(&bundle);
        let first = self.send(&mut a, b"first");
        let (mut b, text) = self.accept(&first).unwrap();
        assert_eq!(text, b"first");
        let reply = self.send(&mut b, b"reply");
        assert_eq!(self.recv(&mut a, &reply).unwrap(), b"reply");
        (a, b)
    }

    fn copy(&mut self, s: &Session) -> Session {
        let blob = s.to_blob(&self.key, &mut self.rng).unwrap();
        Session::from_blob(&self.key, &blob).unwrap()
    }
}

#[test]
fn self_test_passes() {
    Session::self_test().unwrap();
}

#[test]
fn messages_flow_and_both_ratchets_advance() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    assert!(!a.awaiting_reply());
    for i in 0..300usize {
        let msg = vec![i as u8; i % 150];
        let e = w.send(&mut a, &msg);
        assert_eq!(w.recv(&mut b, &e).unwrap(), msg);
        let e = w.send(&mut b, &msg);
        assert_eq!(w.recv(&mut a, &e).unwrap(), msg);
    }
    // Each side has taken a DH step per round trip, and the Braid has
    // completed post-quantum epochs.
    assert!(a.ratchet_steps() > 100 && b.ratchet_steps() > 100);
    assert!(
        a.post_quantum_epoch() > 2,
        "epoch {}",
        a.post_quantum_epoch()
    );
    assert!(b.post_quantum_epoch() > 2);
    assert_eq!(a.remote_identity(), b.local_identity());
    assert_eq!(b.remote_identity(), a.local_identity());
}

#[test]
fn every_plaintext_length_round_trips() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    for n in 0..140 {
        let msg: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
        let e = w.send(&mut a, &msg);
        assert_eq!(w.recv(&mut b, &e).unwrap(), msg);
    }
    // A plaintext ending in 0x80 or zeros survives the padding.
    for msg in [&[0x80u8][..], &[0, 0, 0], &[0x80, 0]] {
        let e = w.send(&mut b, msg);
        assert_eq!(w.recv(&mut a, &e).unwrap(), msg);
    }
}

#[test]
fn messages_arrive_in_any_order() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    let sent: Vec<Vec<u8>> = (0..20).map(|i| w.send(&mut a, &[i])).collect();
    for (i, e) in sent.iter().enumerate().rev() {
        assert_eq!(w.recv(&mut b, e).unwrap(), [i as u8]);
    }
    assert_eq!(b.skipped_keys(), (0, 0));
}

#[test]
fn late_messages_from_an_earlier_chain_still_open() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    let old: Vec<Vec<u8>> = (0..5).map(|i| w.send(&mut a, &[i])).collect();
    w.recv(&mut b, &old[0]).unwrap();
    w.recv(&mut b, &old[4]).unwrap();
    // A full round trip moves both to new chains and new header keys.
    let e = w.send(&mut b, b"x");
    w.recv(&mut a, &e).unwrap();
    let e = w.send(&mut a, b"y");
    w.recv(&mut b, &e).unwrap();
    for i in [3usize, 1, 2] {
        assert_eq!(w.recv(&mut b, &old[i]).unwrap(), [i as u8]);
    }
    assert_eq!(b.skipped_keys().0, 0);
}

#[test]
fn a_message_more_than_max_skip_ahead_is_refused() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    let sent: Vec<Vec<u8>> = (0..MAX_SKIP + 2).map(|_| w.send(&mut a, b"m")).collect();
    let mut b2 = w.copy(&b);
    // Message MAX_SKIP + 1 needs MAX_SKIP + 1 keys skipped.
    assert!(w.recv(&mut b, &sent[MAX_SKIP + 1]).is_err());
    // Message MAX_SKIP needs exactly MAX_SKIP.
    assert_eq!(w.recv(&mut b2, &sent[MAX_SKIP]).unwrap(), b"m");
    assert_eq!(w.recv(&mut b2, &sent[3]).unwrap(), b"m");
}

#[test]
fn a_replayed_message_is_refused() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    let e1 = w.send(&mut a, b"one");
    let e2 = w.send(&mut a, b"two");
    w.recv(&mut b, &e1).unwrap();
    assert!(w.recv(&mut b, &e1).is_err(), "in-order replay");
    w.recv(&mut b, &e2).unwrap();
    let e3 = w.send(&mut a, b"three");
    let e4 = w.send(&mut a, b"four");
    w.recv(&mut b, &e4).unwrap();
    w.recv(&mut b, &e3).unwrap();
    assert!(w.recv(&mut b, &e3).is_err(), "replay of a skipped message");
    assert!(w.recv(&mut b, &e4).is_err());
}

#[test]
fn any_altered_byte_is_refused_and_changes_nothing() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    let e = w.send(&mut a, b"tamper target");
    let generation = b.generation();
    for i in 0..e.len() {
        for bit in [0x01u8, 0x80] {
            let mut t = e.clone();
            t[i] ^= bit;
            assert!(b.decrypt(&t, &mut w.rng).is_err(), "byte {i} bit {bit:#x}");
        }
    }
    for n in 0..e.len() {
        assert!(b.decrypt(&e[..n], &mut w.rng).is_err(), "prefix {n}");
    }
    let mut longer = e.clone();
    longer.push(0);
    assert!(b.decrypt(&longer, &mut w.rng).is_err());
    assert_eq!(b.generation(), generation);
    assert_eq!(w.recv(&mut b, &e).unwrap(), b"tamper target");
}

#[test]
fn an_altered_initial_message_is_refused() {
    let mut w = World::new();
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let first = w.send(&mut a, b"first");
    let remaining = w.store.one_time_remaining();
    for i in (0..first.len()).step_by(11).chain([first.len() - 1]) {
        let mut t = first.clone();
        t[i] ^= 0x04;
        assert!(w.accept(&t).is_err(), "byte {i}");
    }
    for n in (0..first.len()).step_by(97) {
        assert!(w.accept(&first[..n]).is_err(), "prefix {n}");
    }
    assert_eq!(w.store.one_time_remaining(), remaining);
    assert_eq!(w.accept(&first).unwrap().1, b"first");
}

#[test]
fn an_initial_message_is_accepted_once() {
    // With one-time prekeys: the second accept finds them gone.
    let mut w = World::new();
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let first = w.send(&mut a, b"first");
    let before = w.store.one_time_remaining();
    w.accept(&first).unwrap();
    assert_eq!(w.store.one_time_remaining(), (before.0 - 1, before.1 - 1));
    assert!(w.accept(&first).is_err());

    // With only the signed and last-resort prekeys: the replay filter.
    let bundle = w.bundle(false);
    let mut a = w.initiate(&bundle);
    let first = w.send(&mut a, b"no one-time keys");
    let before = w.store.one_time_remaining();
    w.accept(&first).unwrap();
    assert_eq!(w.store.one_time_remaining(), before);
    assert!(w.accept(&first).is_err());
}

#[test]
fn a_one_time_prekey_serves_one_session() {
    let mut w = World::new();
    let bundle = w.bundle(true);
    let mut a1 = w.initiate(&bundle);
    let mut a2 = w.initiate(&bundle);
    let e1 = w.send(&mut a1, b"one");
    let e2 = w.send(&mut a2, b"two");
    w.accept(&e1).unwrap();
    assert!(w.accept(&e2).is_err());
}

#[test]
fn an_uncommitted_accept_leaves_the_store_alone() {
    let mut w = World::new();
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let first = w.send(&mut a, b"first");
    let before = w.store.one_time_remaining();
    {
        let bob = w.bob.identity(&mut w.rng).unwrap();
        let pending = Session::accept(&bob, &mut w.store, &first, &mut w.rng).unwrap();
        let err = pending.commit(&w.key, |_, _| Err("disk full")).unwrap_err();
        assert!(matches!(err, CommitError::Persist("disk full")));
    }
    assert_eq!(w.store.one_time_remaining(), before);
    {
        let bob = w.bob.identity(&mut w.rng).unwrap();
        drop(Session::accept(&bob, &mut w.store, &first, &mut w.rng).unwrap());
    }
    assert_eq!(w.store.one_time_remaining(), before);
    assert_eq!(w.accept(&first).unwrap().1, b"first");
}

#[test]
fn a_failed_persist_releases_nothing_and_changes_nothing() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    let generation = a.generation();
    let err = a
        .encrypt(b"lost", &mut w.rng)
        .unwrap()
        .commit(&w.key, |_| Err(7))
        .unwrap_err();
    assert!(matches!(err, CommitError::Persist(7)));
    assert_eq!(a.generation(), generation);
    let e = w.send(&mut a, b"kept");
    assert_eq!(a.generation(), generation + 1);
    // Bob sees one message, number 0 of the chain: the failed encryption left
    // no gap and used no key.
    assert_eq!(w.recv(&mut b, &e).unwrap(), b"kept");
    assert_eq!(b.skipped_keys(), (0, 0));

    let e = w.send(&mut a, b"again");
    let generation = b.generation();
    assert!(b
        .decrypt(&e, &mut w.rng)
        .unwrap()
        .commit(&w.key, |_| Err(()))
        .is_err());
    assert_eq!(b.generation(), generation);
    assert_eq!(w.recv(&mut b, &e).unwrap(), b"again");
}

#[test]
fn a_bundle_with_any_bad_signature_is_refused() {
    let mut w = World::new();
    let bundle = w.bundle(true);
    let bytes = bundle.to_bytes();
    let alice_keys = SoftwareIdentity::generate(&mut w.rng).unwrap();
    let alice = alice_keys.identity(&mut w.rng).unwrap();
    // Every field: identity (with its binding), device, signed prekey id, key
    // and signature, the one-time prekey, the KEM prekey id, kind, key and
    // signature. Sampled through the KEM key, every byte elsewhere.
    let kem_key = 1 + 128 + 4 + 100 + 1 + 100 + 4 + 1;
    let positions: Vec<usize> = (0..bytes.len())
        .filter(|&i| !(kem_key + 8..kem_key + 1560).contains(&i) || i % 61 == 0)
        .collect();
    for i in positions {
        let mut t = bytes.clone();
        t[i] ^= 0x10;
        let refused = match PrekeyBundle::from_bytes(&t) {
            Err(_) => true,
            Ok(b) => Session::initiate(&alice, dev(1), &b, &mut w.rng).is_err(),
        };
        assert!(refused, "byte {i} of {}", bytes.len());
    }
    // An unsigned prekey (zero signature).
    let mut t = bytes.clone();
    t[1 + 128 + 4 + 36..1 + 128 + 4 + 100].fill(0);
    let b = PrekeyBundle::from_bytes(&t).unwrap();
    assert!(Session::initiate(&alice, dev(1), &b, &mut w.rng).is_err());
    // The untouched bundle works.
    assert!(Session::initiate(&alice, dev(1), &bundle, &mut w.rng).is_ok());
}

#[test]
fn prekeys_signed_by_another_identity_are_refused() {
    let mut w = World::new();
    let mallory = SoftwareIdentity::generate(&mut w.rng).unwrap();
    let m = mallory.identity(&mut w.rng).unwrap();
    let mut store = PrekeyStore::new(dev(1));
    store.generate_signed_prekey(&m, &mut w.rng).unwrap();
    store
        .generate_last_resort_kem_prekey(&m, &mut w.rng)
        .unwrap();
    // Mallory's prekeys presented under Bob's identity.
    let bob = w.bob_public();
    let theirs = store.bundle(m.public(), false).unwrap();
    let pub_m = store.publication(m.public());
    let forged = PrekeyBundle::new(
        bob,
        dev(1),
        pub_m.signed_prekey.unwrap(),
        None,
        pub_m.kem_last_resort_prekey.unwrap(),
    );
    let alice = w.alice.identity(&mut w.rng).unwrap();
    assert!(Session::initiate(&alice, dev(1), &forged, &mut w.rng).is_err());
    assert!(Session::initiate(&alice, dev(1), &theirs, &mut w.rng).is_ok());
}

#[test]
fn an_initial_message_for_another_device_is_refused() {
    let mut w = World::new();
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let first = w.send(&mut a, b"first");
    let bob = w.bob.identity(&mut w.rng).unwrap();
    let mut other = PrekeyStore::new(dev(2));
    other.generate_signed_prekey(&bob, &mut w.rng).unwrap();
    other
        .generate_last_resort_kem_prekey(&bob, &mut w.rng)
        .unwrap();
    assert!(Session::accept(&bob, &mut other, &first, &mut w.rng).is_err());
}

#[test]
fn a_device_cannot_start_a_session_with_itself() {
    let mut w = World::new();
    let bundle = w.bundle(true);
    let bob = w.bob.identity(&mut w.rng).unwrap();
    assert!(Session::initiate(&bob, dev(1), &bundle, &mut w.rng).is_err());
    // Another device of the same identity may.
    assert!(Session::initiate(&bob, dev(2), &bundle, &mut w.rng).is_ok());
}

#[test]
fn the_initiator_repeats_the_prekey_header_until_a_reply() {
    let mut w = World::new();
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let e1 = w.send(&mut a, b"1");
    let e2 = w.send(&mut a, b"2");
    let base = a.base();
    for e in [&e1, &e2] {
        match classify(e).unwrap() {
            EnvelopeKind::Initial {
                base: b,
                sender_device,
                recipient_device,
                ..
            } => {
                assert_eq!(b, base);
                assert_eq!((sender_device, recipient_device), (dev(1), dev(1)));
            }
            other => panic!("{other:?}"),
        }
    }
    // The second initial message goes to the session the first created.
    let (mut b, _) = w.accept(&e1).unwrap();
    assert_eq!(b.base(), base);
    assert_eq!(w.recv(&mut b, &e2).unwrap(), b"2");
    let r = w.send(&mut b, b"r");
    assert_eq!(classify(&r).unwrap(), EnvelopeKind::Ratchet);
    w.recv(&mut a, &r).unwrap();
    assert!(!a.awaiting_reply());
    let e3 = w.send(&mut a, b"3");
    assert_eq!(classify(&e3).unwrap(), EnvelopeKind::Ratchet);
    assert_eq!(w.recv(&mut b, &e3).unwrap(), b"3");
}

#[test]
fn state_blobs_round_trip_and_refuse_everything_else() {
    let mut w = World::new();
    let (mut a, b) = w.pair();
    let blob = b.to_blob(&w.key, &mut w.rng).unwrap();
    let mut b2 = Session::from_blob(&w.key, &blob).unwrap();
    assert_eq!(b2.generation(), b.generation());
    let e = w.send(&mut a, b"after restore");
    assert_eq!(w.recv(&mut b2, &e).unwrap(), b"after restore");

    let other = StateKey::generate(&mut w.rng).unwrap();
    assert!(Session::from_blob(&other, &blob).is_err(), "wrong key");
    assert!(PrekeyStore::from_blob(&w.key, &blob).is_err(), "wrong kind");
    for i in (0..blob.len()).step_by(5) {
        let mut t = blob.clone();
        t[i] ^= 0x01;
        assert!(Session::from_blob(&w.key, &t).is_err(), "byte {i}");
    }
    for n in (0..blob.len()).step_by(23) {
        assert!(
            Session::from_blob(&w.key, &blob[..n]).is_err(),
            "prefix {n}"
        );
    }

    let store_blob = w.store.to_blob(&w.key, &mut w.rng).unwrap();
    assert!(
        Session::from_blob(&w.key, &store_blob).is_err(),
        "wrong kind"
    );
    let restored = PrekeyStore::from_blob(&w.key, &store_blob).unwrap();
    assert_eq!(restored.one_time_remaining(), w.store.one_time_remaining());
    w.store = restored;
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let first = w.send(&mut a, b"restored store");
    assert_eq!(w.accept(&first).unwrap().1, b"restored store");
}

#[test]
fn the_committed_blob_is_the_next_state() {
    let mut w = World::new();
    let (mut a, mut b) = w.pair();
    let mut stored = Vec::new();
    let e = a
        .encrypt(b"m", &mut w.rng)
        .unwrap()
        .commit(&w.key, |blob| -> Result<(), ()> {
            stored = blob.to_vec();
            Ok(())
        })
        .unwrap();
    let restored = Session::from_blob(&w.key, &stored).unwrap();
    assert_eq!(restored.generation(), a.generation());
    w.recv(&mut b, &e).unwrap();
    // The restored copy continues where `a` is: its next message is new to Bob.
    let mut restored = restored;
    let e = w.send(&mut restored, b"from the stored state");
    assert_eq!(w.recv(&mut b, &e).unwrap(), b"from the stored state");
}

#[test]
fn two_devices_of_one_identity_hold_separate_sessions() {
    let mut w = World::new();
    // Provision Alice's second device from her first.
    let (secret, offer) = provision::offer(&mut w.rng).unwrap();
    let payload = provision::ProvisioningPayload {
        identity_secret: ic_ratchet::SecretBytes::from_slice(&w.alice.export_secret()[..]),
        device: dev(2),
        app_data: ic_ratchet::SecretBytes::from_slice(b"account 42"),
    };
    let (message, code_old) =
        provision::provision(&offer.qr(), offer.key_bytes(), &payload, &mut w.rng).unwrap();
    let (received, code_new) = secret.open(&message).unwrap();
    assert!(code_old.matches(code_new.digits()));
    let mut s = [0u8; 64];
    s.copy_from_slice(&received.identity_secret);
    let alice2 = SoftwareIdentity::from_secret(&s).unwrap();

    let bob_pub = w.bob_public();
    let publication = w.store.publication(&bob_pub);
    let bundle_for = |i: usize| {
        PrekeyBundle::new(
            bob_pub.clone(),
            dev(1),
            publication.signed_prekey.clone().unwrap(),
            Some(publication.one_time_prekeys[i].clone()),
            publication.kem_one_time_prekeys[i].clone(),
        )
    };
    let mut a1 = w.initiate(&bundle_for(0));
    let mut a2 = {
        let id = alice2.identity(&mut w.rng).unwrap();
        assert!(id.public().same_keys(a1.local_identity()));
        Session::initiate(&id, received.device, &bundle_for(1), &mut w.rng).unwrap()
    };
    let e1 = w.send(&mut a1, b"from device 1");
    let e2 = w.send(&mut a2, b"from device 2");
    let (mut b1, t1) = w.accept(&e1).unwrap();
    let (mut b2, t2) = w.accept(&e2).unwrap();
    assert_eq!(
        (t1.as_slice(), t2.as_slice()),
        (&b"from device 1"[..], &b"from device 2"[..])
    );
    assert_eq!((b1.remote_device(), b2.remote_device()), (dev(1), dev(2)));
    assert_ne!(b1.base(), b2.base());
    let r1 = w.send(&mut b1, b"to device 1");
    let r2 = w.send(&mut b2, b"to device 2");
    assert!(a2.decrypt(&r1, &mut w.rng).is_err());
    assert!(a1.decrypt(&r2, &mut w.rng).is_err());
    assert_eq!(w.recv(&mut a1, &r1).unwrap(), b"to device 1");
    assert_eq!(w.recv(&mut a2, &r2).unwrap(), b"to device 2");
}

#[test]
fn provisioning_refuses_a_substituted_key_or_altered_message() {
    let mut w = World::new();
    let (secret, offer) = provision::offer(&mut w.rng).unwrap();
    let (_, other) = provision::offer(&mut w.rng).unwrap();
    let payload = provision::ProvisioningPayload {
        identity_secret: ic_ratchet::SecretBytes::from_slice(&[9; 64]),
        device: dev(3),
        app_data: ic_ratchet::SecretBytes::from_slice(b""),
    };
    // The relay swaps in its own key: the QR's hash refuses it.
    assert!(provision::provision(&offer.qr(), other.key_bytes(), &payload, &mut w.rng).is_err());
    let (message, _) =
        provision::provision(&offer.qr(), offer.key_bytes(), &payload, &mut w.rng).unwrap();
    for i in (0..message.len()).step_by(37).chain([message.len() - 1]) {
        let mut t = message.clone();
        t[i] ^= 0x02;
        let (s, _) = provision::offer(&mut w.rng).unwrap();
        // A fresh secret cannot open it at all; the right one refuses the
        // altered copy (checked once, below, to keep the secret single-use).
        assert!(s.open(&t).is_err());
    }
    let mut t = message.clone();
    let last = t.len() - 1;
    t[last] ^= 1;
    assert!(secret.open(&t).is_err());
}

#[test]
fn sealed_sender_names_the_session_and_hides_the_sender() {
    let mut w = World::new();
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let bob_pub = w.bob_public();
    let alice_pub = w.alice_public();
    let mailbox = w.store.publication(&bob_pub).mailbox.unwrap();
    let mailbox = ic_ratchet::MailboxPublic::from_bytes(&mailbox.to_bytes()).unwrap();

    let first = w.send(&mut a, b"sealed hello");
    let sealed_first = sealed::seal(&mailbox, &a, b"cert", &first, &mut w.rng).unwrap();
    assert!(
        !sealed_first.windows(32).any(|x| x == alice_pub.ed25519()),
        "sender visible"
    );
    let content = sealed::open(&w.store, &bob_pub, &sealed_first).unwrap();
    assert!(content.sender.same_keys(&alice_pub));
    assert_eq!(content.sender_device, dev(1));
    assert_eq!(content.certificate, b"cert");
    match classify(&content.envelope).unwrap() {
        EnvelopeKind::Initial { base, .. } => assert_eq!(base, content.session_id),
        other => panic!("{other:?}"),
    }
    let (mut b, text) = w.accept(&content.envelope).unwrap();
    assert_eq!(text, b"sealed hello");
    content.check(&b).unwrap();

    let reply = w.send(&mut b, b"r");
    w.recv(&mut a, &reply).unwrap();
    let e = w.send(&mut a, b"second");
    let sealed_e = sealed::seal(&mailbox, &a, b"", &e, &mut w.rng).unwrap();
    let content = sealed::open(&w.store, &bob_pub, &sealed_e).unwrap();
    // One lookup by session id, then the check, then decryption.
    assert_eq!(content.session_id, b.base());
    content.check(&b).unwrap();
    assert_eq!(w.recv(&mut b, &content.envelope).unwrap(), b"second");

    for i in (0..sealed_e.len()).step_by(29).chain([sealed_e.len() - 1]) {
        let mut t = sealed_e.clone();
        t[i] ^= 0x08;
        assert!(sealed::open(&w.store, &bob_pub, &t).is_err(), "byte {i}");
    }
    // Opened as if for another recipient identity.
    assert!(sealed::open(&w.store, &alice_pub, &sealed_e).is_err());
    // A claim for another session fails the check.
    let (other_a, other_b) = w.pair();
    assert!(content.check(&other_b).is_err());
    // A mailbox key for another device, or signed by someone else, is refused.
    let mut wrong = mailbox.clone();
    wrong.device = dev(9);
    assert!(sealed::seal(&wrong, &a, b"", &e, &mut w.rng).is_err());
    assert!(sealed::seal(&mailbox, &other_a, b"", &e, &mut w.rng).is_ok());
    let mut forged = mailbox.clone();
    forged.signature[5] ^= 1;
    assert!(sealed::seal(&forged, &a, b"", &e, &mut w.rng).is_err());
}

#[test]
fn safety_numbers_are_symmetric_and_cover_both_keys() {
    let mut rng = Rng::from_os().unwrap();
    let mut secret = [7u8; 64];
    let id = |s: &[u8; 64], rng: &mut Rng| {
        let k = SoftwareIdentity::from_secret(s).unwrap();
        let p = k.identity(rng).unwrap().public().clone();
        p
    };
    let a = id(&[1u8; 64], &mut rng);
    let b = id(&secret, &mut rng);
    let n = safety_number(&a, b"alice", &b, b"bob");
    assert_eq!(n, safety_number(&b, b"bob", &a, b"alice"));
    assert!(n.digits().iter().all(u8::is_ascii_digit));

    // Same Ed25519 key, different X25519 key.
    secret[40] ^= 1;
    let b_x = id(&secret, &mut rng);
    assert_eq!(b_x.ed25519(), b.ed25519());
    assert_ne!(n, safety_number(&a, b"alice", &b_x, b"bob"));
    // Same X25519 key, different Ed25519 key.
    secret[40] ^= 1;
    secret[3] ^= 1;
    let b_ed = id(&secret, &mut rng);
    assert_eq!(b_ed.x25519(), b.x25519());
    assert_ne!(n, safety_number(&a, b"alice", &b_ed, b"bob"));
    // The account identifiers.
    assert_ne!(n, safety_number(&a, b"alice", &b, b"bob2"));

    let r = n.rendered();
    assert_eq!(r.len(), 71);
    for (i, c) in r.iter().enumerate() {
        if i % 6 == 5 {
            assert_eq!(*c, b' ');
        } else {
            assert!(c.is_ascii_digit());
        }
    }
    assert!(n.matches(&r));
    assert!(n.matches(n.digits()));
    let dashed: Vec<u8> = n
        .digits()
        .chunks(5)
        .flat_map(|g| g.iter().copied().chain(*b"-"))
        .collect();
    assert!(n.matches(&dashed));
    let mut wrong = *n.digits();
    wrong[59] = if wrong[59] == b'0' { b'1' } else { b'0' };
    assert!(!n.matches(&wrong));
    assert!(!n.matches(&n.digits()[..59]));
    let mut extra = n.digits().to_vec();
    extra.push(b'0');
    assert!(!n.matches(&extra));
    assert!(n.matches_scanned(n.scannable()));
    let mut s = *n.scannable();
    s[10] ^= 1;
    assert!(!n.matches_scanned(&s));
}
