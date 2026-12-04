//! Property tests for ic-ratchet sessions. No published vectors exist for
//! PQXDH, the Triple Ratchet or the ML-KEM Braid; the key derivations are
//! checked against an independent transcription in `src/transcription.rs`.
//! These tests check behaviour: delivery in and out of order, the skip bound,
//! replay and tamper refusal, prekey handling, state blobs, the commit
//! discipline, multiple devices, sealed sender, provisioning and safety
//! numbers. Every behaviour test runs for both suites; the suite tests at
//! the end check the default, the binding and the exclusive policy.

#![cfg(not(ic_approved_only))]

use ic_core::traits::SelfTest;
use ic_drbg::Rng;
use ic_ratchet::provision;
use ic_ratchet::sealed;
use ic_ratchet::{
    classify, safety_number, select_bundle, CommitError, DeviceId, EnvelopeKind, IdentityPublic,
    PrekeyBundle, PrekeyStore, Session, SoftwareIdentity, StateKey, Suite, SuiteError,
    SuiteErrorKind, SuitePolicy, MAX_SKIP, SUITE_MISMATCH, SUITE_REFUSED,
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
    suite: Suite,
    rng: Rng,
    key: StateKey,
    alice: SoftwareIdentity,
    bob: SoftwareIdentity,
    store: PrekeyStore,
}

impl World {
    fn of(suite: Suite) -> Self {
        let mut rng = Rng::from_os().unwrap();
        let key = StateKey::generate(&mut rng).unwrap();
        let alice = SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
        let bob = SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
        let mut store = PrekeyStore::with_suite(suite, dev(1));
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
            suite,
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
        assert_eq!((a.suite(), b.suite()), (self.suite, self.suite));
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
    <ic_ratchet::suite::Cnsa2 as SelfTest>::self_test().unwrap();
}

#[test]
fn messages_flow_and_both_ratchets_advance() {
    for suite in Suite::PREFERENCE {
        messages_flow_and_both_ratchets_advance_in(suite);
    }
}

fn messages_flow_and_both_ratchets_advance_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        every_plaintext_length_round_trips_in(suite);
    }
}

fn every_plaintext_length_round_trips_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        messages_arrive_in_any_order_in(suite);
    }
}

fn messages_arrive_in_any_order_in(suite: Suite) {
    let mut w = World::of(suite);
    let (mut a, mut b) = w.pair();
    let sent: Vec<Vec<u8>> = (0..20).map(|i| w.send(&mut a, &[i])).collect();
    for (i, e) in sent.iter().enumerate().rev() {
        assert_eq!(w.recv(&mut b, e).unwrap(), [i as u8]);
    }
    assert_eq!(b.skipped_keys(), (0, 0));
}

#[test]
fn late_messages_from_an_earlier_chain_still_open() {
    for suite in Suite::PREFERENCE {
        late_messages_from_an_earlier_chain_still_open_in(suite);
    }
}

fn late_messages_from_an_earlier_chain_still_open_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        a_message_more_than_max_skip_ahead_is_refused_in(suite);
    }
}

fn a_message_more_than_max_skip_ahead_is_refused_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        a_replayed_message_is_refused_in(suite);
    }
}

fn a_replayed_message_is_refused_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        any_altered_byte_is_refused_and_changes_nothing_in(suite);
    }
}

fn any_altered_byte_is_refused_and_changes_nothing_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        an_altered_initial_message_is_refused_in(suite);
    }
}

fn an_altered_initial_message_is_refused_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        an_initial_message_is_accepted_once_in(suite);
    }
}

fn an_initial_message_is_accepted_once_in(suite: Suite) {
    // With one-time prekeys: the second accept finds them gone.
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        a_one_time_prekey_serves_one_session_in(suite);
    }
}

fn a_one_time_prekey_serves_one_session_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        an_uncommitted_accept_leaves_the_store_alone_in(suite);
    }
}

fn an_uncommitted_accept_leaves_the_store_alone_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        a_failed_persist_releases_nothing_and_changes_nothing_in(suite);
    }
}

fn a_failed_persist_releases_nothing_and_changes_nothing_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        a_bundle_with_any_bad_signature_is_refused_in(suite);
    }
}

fn a_bundle_with_any_bad_signature_is_refused_in(suite: Suite) {
    let mut w = World::of(suite);
    let bundle = w.bundle(true);
    let bytes = bundle.to_bytes();
    let alice_keys = SoftwareIdentity::generate_suite(suite, &mut w.rng).unwrap();
    let alice = alice_keys.identity(&mut w.rng).unwrap();
    // Every field: identity (with its binding), device, signed prekey id, key
    // and signature, the one-time prekey, the KEM prekey id, kind, key and
    // signature. Sampled through the KEM key, every byte elsewhere.
    let id_len = IdentityPublic::encoded_len(suite);
    let (pub_len, sig_len) = match suite {
        Suite::Cnsa2 => (97, 96),
        _ => (32, 64),
    };
    let ec = 4 + pub_len + sig_len;
    let kem_key = 1 + id_len + 4 + ec + 1 + ec + 4 + 1;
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
    t[1 + id_len + 4 + 4 + pub_len..1 + id_len + 4 + ec].fill(0);
    let b = PrekeyBundle::from_bytes(&t).unwrap();
    assert!(Session::initiate(&alice, dev(1), &b, &mut w.rng).is_err());
    // The untouched bundle works.
    assert!(Session::initiate(&alice, dev(1), &bundle, &mut w.rng).is_ok());
}

#[test]
fn prekeys_signed_by_another_identity_are_refused() {
    for suite in Suite::PREFERENCE {
        prekeys_signed_by_another_identity_are_refused_in(suite);
    }
}

fn prekeys_signed_by_another_identity_are_refused_in(suite: Suite) {
    let mut w = World::of(suite);
    let mallory = SoftwareIdentity::generate_suite(suite, &mut w.rng).unwrap();
    let m = mallory.identity(&mut w.rng).unwrap();
    let mut store = PrekeyStore::with_suite(suite, dev(1));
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
    for suite in Suite::PREFERENCE {
        an_initial_message_for_another_device_is_refused_in(suite);
    }
}

fn an_initial_message_for_another_device_is_refused_in(suite: Suite) {
    let mut w = World::of(suite);
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let first = w.send(&mut a, b"first");
    let bob = w.bob.identity(&mut w.rng).unwrap();
    let mut other = PrekeyStore::with_suite(suite, dev(2));
    other.generate_signed_prekey(&bob, &mut w.rng).unwrap();
    other
        .generate_last_resort_kem_prekey(&bob, &mut w.rng)
        .unwrap();
    assert!(Session::accept(&bob, &mut other, &first, &mut w.rng).is_err());
}

#[test]
fn a_device_cannot_start_a_session_with_itself() {
    for suite in Suite::PREFERENCE {
        a_device_cannot_start_a_session_with_itself_in(suite);
    }
}

fn a_device_cannot_start_a_session_with_itself_in(suite: Suite) {
    let mut w = World::of(suite);
    let bundle = w.bundle(true);
    let bob = w.bob.identity(&mut w.rng).unwrap();
    assert!(Session::initiate(&bob, dev(1), &bundle, &mut w.rng).is_err());
    // Another device of the same identity may.
    assert!(Session::initiate(&bob, dev(2), &bundle, &mut w.rng).is_ok());
}

#[test]
fn the_initiator_repeats_the_prekey_header_until_a_reply() {
    for suite in Suite::PREFERENCE {
        the_initiator_repeats_the_prekey_header_until_a_reply_in(suite);
    }
}

fn the_initiator_repeats_the_prekey_header_until_a_reply_in(suite: Suite) {
    let mut w = World::of(suite);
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
    assert_eq!(classify(&r).unwrap(), EnvelopeKind::Ratchet { suite });
    w.recv(&mut a, &r).unwrap();
    assert!(!a.awaiting_reply());
    let e3 = w.send(&mut a, b"3");
    assert_eq!(classify(&e3).unwrap(), EnvelopeKind::Ratchet { suite });
    assert_eq!(w.recv(&mut b, &e3).unwrap(), b"3");
}

#[test]
fn state_blobs_round_trip_and_refuse_everything_else() {
    for suite in Suite::PREFERENCE {
        state_blobs_round_trip_and_refuse_everything_else_in(suite);
    }
}

fn state_blobs_round_trip_and_refuse_everything_else_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        the_committed_blob_is_the_next_state_in(suite);
    }
}

fn the_committed_blob_is_the_next_state_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        two_devices_of_one_identity_hold_separate_sessions_in(suite);
    }
}

fn two_devices_of_one_identity_hold_separate_sessions_in(suite: Suite) {
    let mut w = World::of(suite);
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
    let alice2 = SoftwareIdentity::from_secret(&received.identity_secret).unwrap();
    assert_eq!(alice2.suite(), suite);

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
    for suite in Suite::PREFERENCE {
        provisioning_refuses_a_substituted_key_or_altered_message_in(suite);
    }
}

fn provisioning_refuses_a_substituted_key_or_altered_message_in(suite: Suite) {
    let mut w = World::of(suite);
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
    for suite in Suite::PREFERENCE {
        sealed_sender_names_the_session_and_hides_the_sender_in(suite);
    }
}

fn sealed_sender_names_the_session_and_hides_the_sender_in(suite: Suite) {
    let mut w = World::of(suite);
    let bundle = w.bundle(true);
    let mut a = w.initiate(&bundle);
    let bob_pub = w.bob_public();
    let alice_pub = w.alice_public();
    let mailbox = w.store.publication(&bob_pub).mailbox.unwrap();
    let mailbox = ic_ratchet::MailboxPublic::from_bytes(&mailbox.to_bytes()).unwrap();

    let first = w.send(&mut a, b"sealed hello");
    let sealed_first = sealed::seal(&mailbox, &a, b"cert", &first, &mut w.rng).unwrap();
    for key in [alice_pub.signing_key(), alice_pub.agreement_key()] {
        assert!(
            !sealed_first.windows(key.len()).any(|x| x == key),
            "sender visible"
        );
    }
    assert_eq!(sealed_first[1], suite.code());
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
    for suite in Suite::PREFERENCE {
        safety_numbers_in(suite);
    }
}

fn safety_numbers_in(suite: Suite) {
    let mut rng = Rng::from_os().unwrap();
    // `suite code || signing secret || agreement secret`.
    let half = (SoftwareIdentity::secret_len(suite) - 1) / 2;
    let secret_of = |fill: u8| {
        let mut s = vec![fill; 1 + 2 * half];
        s[0] = suite.code();
        s
    };
    let id = |s: &[u8], rng: &mut Rng| {
        let k = SoftwareIdentity::from_secret(s).unwrap();
        let p = k.identity(rng).unwrap().public().clone();
        p
    };
    let mut secret = secret_of(7);
    let a = id(&secret_of(1), &mut rng);
    let b = id(&secret, &mut rng);
    let n = safety_number(&a, b"alice", &b, b"bob");
    assert_eq!(n, safety_number(&b, b"bob", &a, b"alice"));
    assert!(n.digits().iter().all(u8::is_ascii_digit));
    assert_eq!(n.scannable()[0], 2, "version 2 binds the suite");

    // Same signing key, different agreement key.
    secret[1 + half + 8] ^= 1;
    let b_x = id(&secret, &mut rng);
    assert_eq!(b_x.signing_key(), b.signing_key());
    assert_ne!(n, safety_number(&a, b"alice", &b_x, b"bob"));
    // Same agreement key, different signing key.
    secret[1 + half + 8] ^= 1;
    secret[3] ^= 1;
    let b_ed = id(&secret, &mut rng);
    assert_eq!(b_ed.agreement_key(), b.agreement_key());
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

// ---- Suites: the default, the binding, the exclusive policy. ----

/// One identity, a store with every kind of prekey, and its bundle.
fn party(suite: Suite, rng: &mut Rng) -> (SoftwareIdentity, PrekeyStore) {
    let keys = SoftwareIdentity::generate_suite(suite, rng).unwrap();
    let mut store = PrekeyStore::with_suite(suite, dev(1));
    let id = keys.identity(rng).unwrap();
    store.generate_signed_prekey(&id, rng).unwrap();
    store.generate_one_time_prekeys(&id, 2, rng).unwrap();
    store.generate_kem_prekeys(&id, 2, rng).unwrap();
    store.generate_last_resort_kem_prekey(&id, rng).unwrap();
    store.generate_mailbox_key(&id, rng).unwrap();
    (keys, store)
}

fn bundle_of(keys: &SoftwareIdentity, store: &PrekeyStore, rng: &mut Rng) -> PrekeyBundle {
    let id = keys.identity(rng).unwrap();
    store.bundle(id.public(), true).unwrap()
}

#[test]
fn new_identities_stores_and_sessions_default_to_cnsa2() {
    let mut rng = Rng::from_os().unwrap();
    let key = StateKey::generate(&mut rng).unwrap();
    assert_eq!(Suite::default(), Suite::Cnsa2);
    assert_eq!(SuitePolicy::default(), SuitePolicy::CnsaFirst);
    let alice = SoftwareIdentity::generate(&mut rng).unwrap();
    let bob = SoftwareIdentity::generate(&mut rng).unwrap();
    assert_eq!((alice.suite(), bob.suite()), (Suite::Cnsa2, Suite::Cnsa2));
    let mut store = PrekeyStore::new(dev(1));
    assert_eq!(store.suite(), Suite::Cnsa2);
    let b_id = bob.identity(&mut rng).unwrap();
    assert_eq!(b_id.public().suite(), Suite::Cnsa2);
    assert_eq!(b_id.public().signing_key().len(), 97);
    store.generate_signed_prekey(&b_id, &mut rng).unwrap();
    store
        .generate_last_resort_kem_prekey(&b_id, &mut rng)
        .unwrap();
    let bundle = store.bundle(b_id.public(), false).unwrap();
    assert_eq!(bundle.suite(), Suite::Cnsa2);
    let a_id = alice.identity(&mut rng).unwrap();
    let mut a = Session::initiate(&a_id, dev(2), &bundle, &mut rng).unwrap();
    assert_eq!(a.suite(), Suite::Cnsa2);
    let report = a.suite_report();
    assert!(report.cnsa2 && !report.fallback && report.reason.is_none());
    assert_eq!(
        report.to_json(),
        "{\"suite\":\"cnsa2-p384-mlkem1024\",\"description\":\"".to_string()
            + Suite::Cnsa2.description()
            + "\",\"cnsa2\":true,\"fallback\":false}"
    );
    let e = a
        .encrypt(b"m", &mut rng)
        .unwrap()
        .commit(&key, ok1)
        .unwrap();
    assert_eq!(e[1], Suite::Cnsa2.code(), "the envelope names its suite");
    let pending = Session::accept(&b_id, &mut store, &e, &mut rng).unwrap();
    assert_eq!(pending.suite(), Suite::Cnsa2);
    let (b, _) = pending.commit(&key, ok2).unwrap();
    assert_eq!(b.suite(), Suite::Cnsa2);
}

#[test]
fn a_fallback_session_reports_itself_machine_readably() {
    let mut w = World::of(Suite::X25519);
    let (a, _) = w.pair();
    let r = a.suite_report();
    assert_eq!(r.suite, Suite::X25519);
    assert!(r.fallback && !r.cnsa2);
    assert_eq!(r.reason, Some(ic_ratchet::suite::FALLBACK_REASON));
    assert_eq!(
        r.recommendation,
        Some(ic_ratchet::suite::FALLBACK_RECOMMENDATION)
    );
    let json = r.to_json();
    assert!(json.contains("\"suite\":\"pq-x25519-mlkem1024\""));
    assert!(json.contains("\"fallback\":true"));
    assert!(json.contains("\"reason\":"));
    assert!(json.contains("\"recommendation\":"));
    // Both suites are hybrids.
    for suite in Suite::PREFERENCE {
        assert!(suite.is_hybrid());
    }
}

/// Parts of one suite are refused, with the typed mismatch error, by parts
/// of the other: an identity meeting a bundle or store, a session meeting an
/// envelope, a store meeting a sealed envelope.
#[test]
fn the_suites_do_not_mix() {
    let mut rng = Rng::from_os().unwrap();
    let key = StateKey::generate(&mut rng).unwrap();
    let (c_keys, mut c_store) = party(Suite::Cnsa2, &mut rng);
    let (x_keys, mut x_store) = party(Suite::X25519, &mut rng);
    let c_bundle = bundle_of(&c_keys, &c_store, &mut rng);
    let x_bundle = bundle_of(&x_keys, &x_store, &mut rng);
    let c_alice_keys = SoftwareIdentity::generate_suite(Suite::Cnsa2, &mut rng).unwrap();
    let x_alice_keys = SoftwareIdentity::generate_suite(Suite::X25519, &mut rng).unwrap();
    let c_alice = c_alice_keys.identity(&mut rng).unwrap();
    let x_alice = x_alice_keys.identity(&mut rng).unwrap();

    // Initiating across suites.
    let e = Session::initiate(&c_alice, dev(2), &x_bundle, &mut rng).unwrap_err();
    assert_eq!(e, SUITE_MISMATCH);
    assert_eq!(SuiteError::kind_of(&e), Some(SuiteErrorKind::Mismatch));
    assert_eq!(
        Session::initiate(&x_alice, dev(2), &c_bundle, &mut rng).unwrap_err(),
        SUITE_MISMATCH
    );
    // Filling a store with the other suite's identity.
    let mut store = PrekeyStore::with_suite(Suite::Cnsa2, dev(5));
    assert_eq!(
        store
            .generate_signed_prekey(&x_alice, &mut rng)
            .unwrap_err(),
        SUITE_MISMATCH
    );
    assert!(store.bundle(x_alice.public(), false).is_err());

    // Accepting across suites: the envelope names X25519, the identity and
    // store are CNSA.
    let mut xa = Session::initiate(&x_alice, dev(2), &x_bundle, &mut rng).unwrap();
    let x_first = xa
        .encrypt(b"x", &mut rng)
        .unwrap()
        .commit(&key, ok1)
        .unwrap();
    let c_bob = c_keys.identity(&mut rng).unwrap();
    assert_eq!(
        Session::accept(&c_bob, &mut c_store, &x_first, &mut rng).unwrap_err(),
        SUITE_MISMATCH
    );
    // Rewriting the suite byte does not help: the CNSA side then fails to
    // parse or authenticate the X25519 contents.
    let mut relabelled = x_first.clone();
    relabelled[1] = Suite::Cnsa2.code();
    assert!(Session::accept(&c_bob, &mut c_store, &relabelled, &mut rng).is_err());
    let x_bob = x_keys.identity(&mut rng).unwrap();
    assert!(Session::accept(&x_bob, &mut x_store, &relabelled, &mut rng).is_err());

    // A session meeting the other suite's envelope.
    let (mut xb, _) = Session::accept(&x_bob, &mut x_store, &x_first, &mut rng)
        .unwrap()
        .commit(&key, ok2)
        .unwrap();
    let mut ca = Session::initiate(&c_alice, dev(2), &c_bundle, &mut rng).unwrap();
    let c_first = ca
        .encrypt(b"c", &mut rng)
        .unwrap()
        .commit(&key, ok1)
        .unwrap();
    let (mut cb, _) = Session::accept(&c_bob, &mut c_store, &c_first, &mut rng)
        .unwrap()
        .commit(&key, ok2)
        .unwrap();
    let c_msg = cb
        .encrypt(b"c2", &mut rng)
        .unwrap()
        .commit(&key, ok1)
        .unwrap();
    let x_msg = xb
        .encrypt(b"x2", &mut rng)
        .unwrap()
        .commit(&key, ok1)
        .unwrap();
    assert_eq!(xa.decrypt(&c_msg, &mut rng).unwrap_err(), SUITE_MISMATCH);
    assert_eq!(ca.decrypt(&x_msg, &mut rng).unwrap_err(), SUITE_MISMATCH);
    let mut t = x_msg.clone();
    t[1] = Suite::Cnsa2.code();
    assert!(ca.decrypt(&t, &mut rng).is_err());
    // The right sessions still work.
    assert_eq!(
        &*ca.decrypt(&c_msg, &mut rng)
            .unwrap()
            .commit(&key, ok1)
            .unwrap(),
        b"c2"
    );
    assert_eq!(
        &*xa.decrypt(&x_msg, &mut rng)
            .unwrap()
            .commit(&key, ok1)
            .unwrap(),
        b"x2"
    );

    // Sealed sender: an X25519 mailbox for a CNSA session, and a sealed
    // envelope opened by the other suite's store.
    let x_mailbox = x_store.publication(x_bob.public()).mailbox.unwrap();
    assert_eq!(
        sealed::seal(&x_mailbox, &ca, b"", &c_msg, &mut rng).unwrap_err(),
        SUITE_MISMATCH
    );
    let x_sealed = sealed::seal(&x_mailbox, &xa, b"", &x_msg, &mut rng).unwrap();
    assert_eq!(
        sealed::open(&c_store, c_bob.public(), &x_sealed).unwrap_err(),
        SUITE_MISMATCH
    );
    assert!(sealed::open(&x_store, x_bob.public(), &x_sealed).is_ok());

    // A blob's suite byte is authenticated.
    let blob = ca.to_blob(&key, &mut rng).unwrap();
    let mut t = blob.clone();
    t[7] = Suite::X25519.code();
    assert!(Session::from_blob(&key, &t).is_err());
    assert_eq!(
        Session::from_blob(&key, &blob).unwrap().suite(),
        Suite::Cnsa2
    );
}

/// The exclusive policy refuses an X25519-suite peer, at every entry point,
/// with the typed `SUITE_REFUSED`, and admits the CNSA suite.
#[test]
fn the_exclusive_policy_refuses_the_fallback_with_a_typed_error() {
    let mut rng = Rng::from_os().unwrap();
    let key = StateKey::generate(&mut rng).unwrap();
    let ex = SuitePolicy::Cnsa2Exclusive;
    assert_eq!(ex.id(), "cnsa2-exclusive");
    assert!(ex.permits(Suite::Cnsa2) && !ex.permits(Suite::X25519));
    assert_eq!(
        ex.admit(Suite::X25519),
        Err(SuiteError::Refused {
            suite: Suite::X25519,
            policy: ex
        })
    );
    let (x_keys, mut x_store) = party(Suite::X25519, &mut rng);
    let (c_keys, mut c_store) = party(Suite::Cnsa2, &mut rng);
    let x_bundle = bundle_of(&x_keys, &x_store, &mut rng);
    let c_bundle = bundle_of(&c_keys, &c_store, &mut rng);
    let x_alice_keys = SoftwareIdentity::generate_suite(Suite::X25519, &mut rng).unwrap();
    let x_alice = x_alice_keys.identity(&mut rng).unwrap();
    let c_alice_keys = SoftwareIdentity::generate_suite(Suite::Cnsa2, &mut rng).unwrap();
    let c_alice = c_alice_keys.identity(&mut rng).unwrap();

    // Initiating to a fallback peer.
    let e = Session::initiate_with_policy(ex, &x_alice, dev(2), &x_bundle, &mut rng).unwrap_err();
    assert_eq!(e, SUITE_REFUSED);
    assert_eq!(SuiteError::kind_of(&e), Some(SuiteErrorKind::Refused));
    assert_ne!(e, SUITE_MISMATCH);
    // Even a CNSA initiator handed a fallback bundle hears "refused", not
    // "mismatch": the policy speaks first.
    assert_eq!(
        Session::initiate_with_policy(ex, &c_alice, dev(2), &x_bundle, &mut rng).unwrap_err(),
        SUITE_REFUSED
    );
    // Accepting a fallback initial message.
    let mut xa = Session::initiate(&x_alice, dev(2), &x_bundle, &mut rng).unwrap();
    let x_first = xa
        .encrypt(b"x", &mut rng)
        .unwrap()
        .commit(&key, ok1)
        .unwrap();
    let x_bob = x_keys.identity(&mut rng).unwrap();
    assert_eq!(
        Session::accept_with_policy(ex, &x_bob, &mut x_store, &x_first, &mut rng).unwrap_err(),
        SUITE_REFUSED
    );
    // Loading a stored fallback session.
    let (xb, _) = Session::accept(&x_bob, &mut x_store, &x_first, &mut rng)
        .unwrap()
        .commit(&key, ok2)
        .unwrap();
    let x_blob = xb.to_blob(&key, &mut rng).unwrap();
    assert_eq!(
        Session::from_blob_with_policy(ex, &key, &x_blob).unwrap_err(),
        SUITE_REFUSED
    );
    assert!(Session::from_blob(&key, &x_blob).is_ok());
    // Choosing a bundle: only a fallback bundle on offer.
    assert_eq!(
        select_bundle(
            ex,
            &[Suite::Cnsa2, Suite::X25519],
            core::slice::from_ref(&x_bundle)
        )
        .unwrap_err(),
        SUITE_REFUSED
    );

    // The CNSA suite is admitted everywhere.
    let mut ca = Session::initiate_with_policy(ex, &c_alice, dev(2), &c_bundle, &mut rng).unwrap();
    let c_first = ca
        .encrypt(b"c", &mut rng)
        .unwrap()
        .commit(&key, ok1)
        .unwrap();
    let c_bob = c_keys.identity(&mut rng).unwrap();
    let (cb, text) = Session::accept_with_policy(ex, &c_bob, &mut c_store, &c_first, &mut rng)
        .unwrap()
        .commit(&key, ok2)
        .unwrap();
    assert_eq!(&*text, b"c");
    let blob = cb.to_blob(&key, &mut rng).unwrap();
    assert!(Session::from_blob_with_policy(ex, &key, &blob).is_ok());
}

#[test]
fn select_bundle_prefers_cnsa2_and_falls_back_only_when_allowed() {
    let mut rng = Rng::from_os().unwrap();
    let (x_keys, x_store) = party(Suite::X25519, &mut rng);
    let (c_keys, c_store) = party(Suite::Cnsa2, &mut rng);
    let x = bundle_of(&x_keys, &x_store, &mut rng);
    let c = bundle_of(&c_keys, &c_store, &mut rng);
    let both = [Suite::Cnsa2, Suite::X25519];
    let first = SuitePolicy::CnsaFirst;
    // CNSA whenever both sides have it, in either order of offer.
    for offered in [[x.clone(), c.clone()], [c.clone(), x.clone()]] {
        let (b, r) = select_bundle(first, &both, &offered).unwrap();
        assert_eq!(b.suite(), Suite::Cnsa2);
        assert!(!r.fallback);
    }
    // The fallback, reported as such, when the peer offers only it.
    let (b, r) = select_bundle(first, &both, core::slice::from_ref(&x)).unwrap();
    assert_eq!(b.suite(), Suite::X25519);
    assert!(r.fallback && r.reason.is_some());
    // No shared suite at all.
    assert_eq!(
        select_bundle(first, &[Suite::Cnsa2], core::slice::from_ref(&x)).unwrap_err(),
        SUITE_MISMATCH
    );
    assert_eq!(
        select_bundle(first, &both, &[]).unwrap_err(),
        SUITE_MISMATCH
    );
}

/// The same key bytes under the two suites give different safety numbers:
/// the suite is in the hash input. (The unit test in `fingerprint.rs` holds
/// the bytes fixed; here the identities are real.)
#[test]
fn safety_numbers_differ_between_suites() {
    let mut rng = Rng::from_os().unwrap();
    let c = SoftwareIdentity::generate_suite(Suite::Cnsa2, &mut rng).unwrap();
    let x = SoftwareIdentity::generate_suite(Suite::X25519, &mut rng).unwrap();
    let c = c.identity(&mut rng).unwrap().public().clone();
    let x = x.identity(&mut rng).unwrap().public().clone();
    let n = safety_number(&c, b"a", &c, b"b");
    assert_ne!(n, safety_number(&x, b"a", &x, b"b"));
}

/// P-384's group order, for building a high-s signature.
const P384_N: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// `n - s`, big-endian.
fn negate_s(s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 48];
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let mut d = P384_N[i] as i16 - s[i] as i16 - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    out
}

/// A CNSA prekey signature re-encoded with `n - s` is still a valid ECDSA
/// signature, but is refused: signatures are accepted only in low-s form.
#[test]
fn a_high_s_ecdsa_signature_is_refused() {
    use ic_core::traits::SignatureScheme;
    let mut rng = Rng::from_os().unwrap();
    let (c_keys, c_store) = party(Suite::Cnsa2, &mut rng);
    let bundle = bundle_of(&c_keys, &c_store, &mut rng);
    let mut bytes = bundle.to_bytes();
    let id_len = IdentityPublic::encoded_len(Suite::Cnsa2);
    // The signed prekey's signature: after version, identity, device, id and
    // the 97-byte key.
    let sig_at = 1 + id_len + 4 + 4 + 97;
    let sig = bytes[sig_at..sig_at + 96].to_vec();
    assert!(ic_ec::p384::EcdsaP384Sha384::has_low_s(&sig).unwrap());
    let high_s = negate_s(&sig[48..]);
    bytes[sig_at + 48..sig_at + 96].copy_from_slice(&high_s);
    let high = bytes[sig_at..sig_at + 96].to_vec();
    assert!(!ic_ec::p384::EcdsaP384Sha384::has_low_s(&high).unwrap());
    // ECDSA itself accepts it (FIPS 186-5)...
    let mut msg = b"IronCrypto-ic-ratchet-v1-cnsa2 ec signed prekey".to_vec();
    msg.extend_from_slice(&1u32.to_be_bytes());
    msg.extend_from_slice(&bytes[1 + id_len + 4..1 + id_len + 8]);
    msg.push(0x24);
    msg.extend_from_slice(&bytes[1 + id_len + 8..1 + id_len + 8 + 97]);
    let signer = bundle.identity().signing_key();
    ic_ec::p384::EcdsaP384Sha384::verify(signer, &msg, &sig).unwrap();
    ic_ec::p384::EcdsaP384Sha384::verify(signer, &msg, &high).unwrap();
    // ...and ic-ratchet refuses it.
    let alice_keys = SoftwareIdentity::generate_suite(Suite::Cnsa2, &mut rng).unwrap();
    let alice = alice_keys.identity(&mut rng).unwrap();
    let forged = PrekeyBundle::from_bytes(&bytes).unwrap();
    assert!(Session::initiate(&alice, dev(2), &forged, &mut rng).is_err());
    assert!(Session::initiate(&alice, dev(2), &bundle, &mut rng).is_ok());
}
