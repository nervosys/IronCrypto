//! Identity sets and the set safety number, tested against their rules: no
//! vectors exist, and none are invented. Where a test needs a set the crate
//! would never make (unsorted, duplicated, naming someone else's identity),
//! it builds the encoding and the signatures itself from the rule in
//! `src/set.rs`'s documentation, so the refusal is shown on bytes whose
//! every signature is valid.

#![cfg(not(ic_approved_only))]

use ic_core::sig::Signer;
use ic_drbg::Rng;
use ic_ec::p384::EcdsaP384Sha384;
use ic_ratchet::{
    safety_number, safety_number_set, select_bundle_for_set, DeviceId, IdentitySet, PrekeyBundle,
    PrekeyStore, Session, SoftwareIdentity, Suite, SuitePolicy, SET_BAD_SIGNATURE,
    SET_BUNDLE_MISMATCH, SET_DUPLICATE_SUITE, SET_MALFORMED, SET_NOT_CANONICAL, SET_TRAILING_BYTES,
    SUITE_MISMATCH, SUITE_REFUSED,
};

const LABEL: &[u8] = b"IronCrypto-ic-ratchet-v1 identity-set v1";

fn rng() -> Rng {
    Rng::from_os().unwrap()
}

fn keys(suite: Suite, rng: &mut Rng) -> SoftwareIdentity {
    SoftwareIdentity::generate_suite(suite, rng).unwrap()
}

/// A set signed by the crate from these key holders.
fn set_of(holders: &[&SoftwareIdentity], rng: &mut Rng) -> IdentitySet {
    let ids: Vec<_> = holders.iter().map(|k| k.identity(rng).unwrap()).collect();
    let refs: Vec<_> = ids.iter().collect();
    IdentitySet::sign(&refs, rng).unwrap()
}

/// The body as the rule writes it, members in the order given (not sorted).
fn body(holders: &[&SoftwareIdentity], rng: &mut Rng) -> Vec<u8> {
    let mut b = vec![1u8, holders.len() as u8];
    for k in holders {
        b.extend_from_slice(&k.identity(rng).unwrap().public().to_bytes());
    }
    b
}

/// A member's signature over `body` by the rule: its suite's scheme in wire
/// form, over `LABEL || u8 len(id) || id || body`.
fn sign_raw(k: &SoftwareIdentity, body: &[u8], rng: &mut Rng) -> Vec<u8> {
    let suite = k.suite();
    let id = suite.id().as_bytes();
    let mut m = LABEL.to_vec();
    m.push(id.len() as u8);
    m.extend_from_slice(id);
    m.extend_from_slice(body);
    let mut out = [0u8; 128];
    let n = k
        .sign(suite.signature_algorithm(), &m, rng, &mut out)
        .unwrap();
    match suite {
        Suite::X25519 => out[..n].to_vec(),
        Suite::Cnsa2 => {
            let mut sig = [0u8; 96];
            ic_pkix::ecdsa_signature::from_der(&out[..n], &mut sig).unwrap();
            EcdsaP384Sha384::normalize_s(&mut sig).unwrap();
            sig.to_vec()
        }
        _ => unreachable!(),
    }
}

/// A whole encoding by the rule, every member signing, in the order given.
fn encode_raw(holders: &[&SoftwareIdentity], rng: &mut Rng) -> Vec<u8> {
    let b = body(holders, rng);
    let mut out = b.clone();
    for k in holders {
        out.extend_from_slice(&sign_raw(k, &b, rng));
    }
    out
}

#[test]
fn a_set_round_trips_sorted_and_answers_its_accessors() {
    let mut rng = rng();
    let (c, x) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    // Signed in either order, the set is sorted by suite code: X25519 (1),
    // then CNSA 2.0 (2).
    for holders in [[&c, &x], [&x, &c]] {
        let set = set_of(&holders, &mut rng);
        let bytes = set.to_bytes();
        let back = IdentitySet::parse(&bytes).unwrap();
        assert_eq!(back, set);
        assert_eq!(back.to_bytes(), bytes);
        assert_eq!(
            back.suites().collect::<Vec<_>>(),
            [Suite::X25519, Suite::Cnsa2]
        );
        assert_eq!(back.members().len(), 2);
        assert!(back.has(Suite::Cnsa2) && back.has(Suite::X25519));
        assert!(back
            .get(Suite::Cnsa2)
            .unwrap()
            .same_keys(c.identity(&mut rng).unwrap().public()));
        assert!(back
            .get(Suite::X25519)
            .unwrap()
            .same_keys(x.identity(&mut rng).unwrap().public()));
    }
    for k in [&c, &x] {
        let set = set_of(&[k], &mut rng);
        let back = IdentitySet::parse(&set.to_bytes()).unwrap();
        assert_eq!(back.suites().collect::<Vec<_>>(), [k.suite()]);
        assert!(!back.has(if k.suite() == Suite::Cnsa2 {
            Suite::X25519
        } else {
            Suite::Cnsa2
        }));
    }
    // The rule's encoding, made independently here, is what the crate makes
    // and accepts (signatures aside, which an ECDSA signer may vary).
    let raw = encode_raw(&[&x, &c], &mut rng);
    let parsed = IdentitySet::parse(&raw).unwrap();
    assert_eq!(parsed.to_bytes(), raw);
    let made = set_of(&[&c, &x], &mut rng).to_bytes();
    let body_len = raw.len() - 96 - 64;
    assert_eq!(made[..body_len], raw[..body_len]);
}

#[test]
fn sign_refuses_no_member_too_many_and_duplicate_suites() {
    let mut rng = rng();
    let (c1, c2, x) = (
        keys(Suite::Cnsa2, &mut rng),
        keys(Suite::Cnsa2, &mut rng),
        keys(Suite::X25519, &mut rng),
    );
    assert_eq!(IdentitySet::sign(&[], &mut rng).unwrap_err(), SET_MALFORMED);
    let (i1, i2, ix) = (
        c1.identity(&mut rng).unwrap(),
        c2.identity(&mut rng).unwrap(),
        x.identity(&mut rng).unwrap(),
    );
    assert_eq!(
        IdentitySet::sign(&[&i1, &i2], &mut rng).unwrap_err(),
        SET_DUPLICATE_SUITE
    );
    assert_eq!(
        IdentitySet::sign(&[&i1, &ix, &i2], &mut rng).unwrap_err(),
        SET_MALFORMED
    );
}

#[test]
fn a_duplicate_suite_is_refused_even_with_every_signature_valid() {
    let mut rng = rng();
    for suite in Suite::PREFERENCE {
        let (a, b) = (keys(suite, &mut rng), keys(suite, &mut rng));
        let raw = encode_raw(&[&a, &b], &mut rng);
        assert_eq!(IdentitySet::parse(&raw).unwrap_err(), SET_DUPLICATE_SUITE);
    }
}

#[test]
fn unsorted_members_are_refused_even_with_every_signature_valid() {
    let mut rng = rng();
    let (c, x) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let raw = encode_raw(&[&c, &x], &mut rng);
    assert_eq!(IdentitySet::parse(&raw).unwrap_err(), SET_NOT_CANONICAL);
}

#[test]
fn malformed_encodings_and_trailing_bytes_are_refused() {
    let mut rng = rng();
    let (c, x) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let good = set_of(&[&c, &x], &mut rng).to_bytes();
    let mut t = good.clone();
    t[0] = 2; // version
    assert_eq!(IdentitySet::parse(&t).unwrap_err(), SET_MALFORMED);
    for count in [0u8, 3, 255] {
        let mut t = good.clone();
        t[1] = count;
        assert_eq!(IdentitySet::parse(&t).unwrap_err(), SET_MALFORMED);
    }
    let mut t = good.clone();
    t[2] = 9; // an unknown suite code
    assert_eq!(IdentitySet::parse(&t).unwrap_err(), SET_MALFORMED);
    for len in [0, 1, 2, 3, 100] {
        assert_eq!(IdentitySet::parse(&good[..len]).unwrap_err(), SET_MALFORMED);
    }
    let mut t = good.clone();
    t.push(0);
    assert_eq!(IdentitySet::parse(&t).unwrap_err(), SET_TRAILING_BYTES);
}

#[test]
fn every_signature_must_be_present_and_valid() {
    let mut rng = rng();
    let (c, x) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let set = set_of(&[&c, &x], &mut rng);
    let good = set.to_bytes();
    // Signatures in member order: X25519's 64 bytes, then CNSA's 96.
    let sig_x = good.len() - 96 - 64;
    let sig_c = good.len() - 96;
    for at in [sig_x, sig_x + 63, sig_c, sig_c + 95] {
        let mut t = good.clone();
        t[at] ^= 1;
        assert_eq!(
            IdentitySet::parse(&t).unwrap_err(),
            SET_BAD_SIGNATURE,
            "{at}"
        );
    }
    // Missing: the last signature, part of it, or both.
    for cut in [1, 96, 96 + 64] {
        assert_eq!(
            IdentitySet::parse(&good[..good.len() - cut]).unwrap_err(),
            SET_BAD_SIGNATURE,
            "{cut}"
        );
    }
    // One member signing alone is not enough, whichever it is.
    for signer in [&c, &x] {
        let b = body(&[&x, &c], &mut rng);
        let mut t = b.clone();
        for k in [&x, &c] {
            let sig = sign_raw(k, &b, &mut rng);
            if std::ptr::eq(k, signer) {
                t.extend_from_slice(&sig);
            } else {
                t.extend_from_slice(&vec![0u8; sig.len()]);
            }
        }
        assert_eq!(IdentitySet::parse(&t).unwrap_err(), SET_BAD_SIGNATURE);
    }
}

#[test]
fn stripping_swapping_or_adding_a_member_breaks_the_set() {
    let mut rng = rng();
    let (c, x) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let (mc, mx) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let full = set_of(&[&c, &x], &mut rng).to_bytes();
    let xlen = 129;
    let clen = 291;
    let members_x = &full[2..2 + xlen];
    let members_c = &full[2 + xlen..2 + xlen + clen];
    let sig_x = &full[2 + xlen + clen..2 + xlen + clen + 64];
    let sig_c = &full[2 + xlen + clen + 64..];

    // Strip: keep one member and its signature, count 1.
    for (m, s) in [(members_x, sig_x), (members_c, sig_c)] {
        let mut t = vec![1u8, 1];
        t.extend_from_slice(m);
        t.extend_from_slice(s);
        assert_eq!(IdentitySet::parse(&t).unwrap_err(), SET_BAD_SIGNATURE);
    }

    // Swap: Mallory's identity of the same suite in place of one member,
    // with Mallory signing the new body; the other member's signature is the
    // one from the honest set.
    for (keep_c, mallory) in [(true, &mx), (false, &mc)] {
        let holders: [&SoftwareIdentity; 2] = if keep_c { [mallory, &c] } else { [&x, mallory] };
        let b = body(&holders, &mut rng);
        let mut t = b.clone();
        if keep_c {
            t.extend_from_slice(&sign_raw(mallory, &b, &mut rng));
            t.extend_from_slice(sig_c);
        } else {
            t.extend_from_slice(sig_x);
            t.extend_from_slice(&sign_raw(mallory, &b, &mut rng));
        }
        assert_eq!(IdentitySet::parse(&t).unwrap_err(), SET_BAD_SIGNATURE);
    }

    // Add: to a one-member set, a second member signing the new body; the
    // original member's signature is over the old one.
    let only_c = set_of(&[&c], &mut rng).to_bytes();
    let old_sig_c = &only_c[only_c.len() - 96..];
    let b = body(&[&mx, &c], &mut rng);
    let mut t = b.clone();
    t.extend_from_slice(&sign_raw(&mx, &b, &mut rng));
    t.extend_from_slice(old_sig_c);
    assert_eq!(IdentitySet::parse(&t).unwrap_err(), SET_BAD_SIGNATURE);
}

#[test]
fn strongest_common_under_both_policies() {
    let mut rng = rng();
    let (c1, x1, c2, x2) = (
        keys(Suite::Cnsa2, &mut rng),
        keys(Suite::X25519, &mut rng),
        keys(Suite::Cnsa2, &mut rng),
        keys(Suite::X25519, &mut rng),
    );
    let both1 = set_of(&[&c1, &x1], &mut rng);
    let both2 = set_of(&[&c2, &x2], &mut rng);
    let only_x2 = set_of(&[&x2], &mut rng);
    let only_c2 = set_of(&[&c2], &mut rng);
    let only_x1 = set_of(&[&x1], &mut rng);
    let first = SuitePolicy::CnsaFirst;
    let excl = SuitePolicy::Cnsa2Exclusive;
    for (a, b, want_first, want_excl) in [
        (&both1, &both2, Ok(Suite::Cnsa2), Ok(Suite::Cnsa2)),
        (&both1, &only_c2, Ok(Suite::Cnsa2), Ok(Suite::Cnsa2)),
        (&both1, &only_x2, Ok(Suite::X25519), Err(SUITE_REFUSED)),
        (&only_x1, &only_x2, Ok(Suite::X25519), Err(SUITE_REFUSED)),
        (&only_x1, &only_c2, Err(SUITE_MISMATCH), Err(SUITE_REFUSED)),
    ] {
        assert_eq!(a.strongest_common(b, first), want_first);
        assert_eq!(b.strongest_common(a, first), want_first);
        assert_eq!(a.strongest_common(b, excl), want_excl);
        assert_eq!(b.strongest_common(a, excl), want_excl);
    }
}

fn bundle(k: &SoftwareIdentity, rng: &mut Rng) -> PrekeyBundle {
    let id = k.identity(rng).unwrap();
    let mut store = PrekeyStore::with_suite(k.suite(), DeviceId::new(1).unwrap());
    store.generate_signed_prekey(&id, rng).unwrap();
    store.generate_last_resort_kem_prekey(&id, rng).unwrap();
    store.bundle(id.public(), false).unwrap()
}

#[test]
fn a_set_selects_the_strongest_bundle_of_its_own_member_and_never_a_weaker_one() {
    let mut rng = rng();
    let (ac, ax) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let (bc, bx) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let mallory_c = keys(Suite::Cnsa2, &mut rng);
    let alice = set_of(&[&ac, &ax], &mut rng);
    let bob = set_of(&[&bc, &bx], &mut rng);
    let (b_c, b_x, m_c) = (
        bundle(&bc, &mut rng),
        bundle(&bx, &mut rng),
        bundle(&mallory_c, &mut rng),
    );

    let offered = [b_x.clone(), b_c.clone()];
    let (chosen, report) =
        select_bundle_for_set(SuitePolicy::CnsaFirst, &alice, &bob, &offered).unwrap();
    assert_eq!(chosen.suite(), Suite::Cnsa2);
    assert!(report.cnsa2 && !report.fallback);
    let a = ac.identity(&mut rng).unwrap();
    let s = Session::initiate(&a, DeviceId::new(1).unwrap(), chosen, &mut rng).unwrap();
    assert_eq!(s.suite(), Suite::Cnsa2);

    // The CNSA bundle withheld: no fallback to X25519.
    assert_eq!(
        select_bundle_for_set(
            SuitePolicy::CnsaFirst,
            &alice,
            &bob,
            std::slice::from_ref(&b_x)
        )
        .unwrap_err(),
        SET_BUNDLE_MISMATCH
    );
    // Another identity's CNSA bundle in its place: refused.
    assert_eq!(
        select_bundle_for_set(
            SuitePolicy::CnsaFirst,
            &alice,
            &bob,
            &[m_c.clone(), b_x.clone()]
        )
        .unwrap_err(),
        SET_BUNDLE_MISMATCH
    );
    // With Mallory's first, Bob's is still found.
    let with_mallory = [m_c.clone(), b_c.clone()];
    let (chosen, _) =
        select_bundle_for_set(SuitePolicy::CnsaFirst, &alice, &bob, &with_mallory).unwrap();
    assert!(chosen.identity().same_keys(bob.get(Suite::Cnsa2).unwrap()));

    // A contact with only the fallback: X25519 by default, refused when
    // exclusive.
    let bob_x = set_of(&[&bx], &mut rng);
    let (chosen, report) =
        select_bundle_for_set(SuitePolicy::CnsaFirst, &alice, &bob_x, &offered).unwrap();
    assert_eq!(chosen.suite(), Suite::X25519);
    assert!(report.fallback);
    assert_eq!(
        select_bundle_for_set(SuitePolicy::Cnsa2Exclusive, &alice, &bob_x, &offered).unwrap_err(),
        SUITE_REFUSED
    );
}

#[test]
fn the_set_safety_number_is_symmetric_and_covers_every_suite_of_both_sides() {
    let mut rng = rng();
    let (ac, ax) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let (bc, bx) = (keys(Suite::Cnsa2, &mut rng), keys(Suite::X25519, &mut rng));
    let other_x = keys(Suite::X25519, &mut rng);
    let a = set_of(&[&ac, &ax], &mut rng);
    let b = set_of(&[&bc, &bx], &mut rng);
    let n = safety_number_set(&a, b"alice", &b, b"bob");

    // Symmetric, and the same however the sets were signed.
    assert_eq!(n, safety_number_set(&b, b"bob", &a, b"alice"));
    let a_again = set_of(&[&ax, &ac], &mut rng);
    assert_eq!(n, safety_number_set(&a_again, b"alice", &b, b"bob"));
    assert_eq!(n.scannable()[0], 3);
    assert!(n.matches(&n.rendered()));
    assert!(n.matches_scanned(n.scannable()));

    // A suite removed from either side, or a member changed, changes it.
    let variants = [
        safety_number_set(&set_of(&[&ac], &mut rng), b"alice", &b, b"bob"),
        safety_number_set(&set_of(&[&ax], &mut rng), b"alice", &b, b"bob"),
        safety_number_set(&a, b"alice", &set_of(&[&bc], &mut rng), b"bob"),
        safety_number_set(&a, b"alice", &set_of(&[&bx], &mut rng), b"bob"),
        safety_number_set(&a, b"alice", &set_of(&[&bc, &other_x], &mut rng), b"bob"),
        safety_number_set(&a, b"alice", &b, b"bobby"),
    ];
    for (i, v) in variants.iter().enumerate() {
        assert_ne!(v.digits(), n.digits(), "variant {i}");
        assert_ne!(v.scannable(), n.scannable(), "variant {i}");
        assert!(!n.matches(&v.rendered()), "variant {i}");
    }
    // Removed on one side, the change shows in that side's half: the
    // number is not the other side's alone.
    assert_ne!(variants[2].digits(), variants[3].digits());

    // Never equal to a single-identity number over the same identities.
    let one_a = set_of(&[&ac], &mut rng);
    let one_b = set_of(&[&bc], &mut rng);
    let single = safety_number(
        one_a.get(Suite::Cnsa2).unwrap(),
        b"alice",
        one_b.get(Suite::Cnsa2).unwrap(),
        b"bob",
    );
    let as_set = safety_number_set(&one_a, b"alice", &one_b, b"bob");
    assert_ne!(single.digits(), as_set.digits());
    assert_eq!(single.scannable()[0], 2);
}
