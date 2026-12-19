#![cfg(all(ic_experimental, not(ic_approved_only)))]
use ic_core::{its::*, ErrorKind, Result, Zeroizing};
use std::{cell::Cell, rc::Rc};

// Constructed public inputs. No key material for production.
const WIDTH: usize = 6;
const PAGE: usize = WIDTH * 2 + PAGE_OVERHEAD;
const ID: Identity = Identity {
    stream: 17,
    direction: Direction::Forward,
};
const E: Evidence = Evidence {
    source: 5,
    batch: 9,
    min_bits: 2048,
};

#[derive(Clone, Default)]
struct Witness(Rc<Cell<u64>>, bool);
impl Counter for Witness {
    fn next(&self, _: Binding) -> Result<u64> {
        Ok(self.0.get())
    }
    fn advance(&mut self, _: Binding, expected: u64) -> Result<()> {
        if expected != self.0.get() {
            return Err(ic_core::err!(ProviderRefused, "stale"));
        }
        self.0.set(expected + 1);
        if self.1 {
            return Err(ic_core::err!(ProviderRefused, "lost acknowledgement"));
        }
        Ok(())
    }
}
fn book(bytes: &mut [u8], role: Role, c: Witness) -> Book<'_, Witness> {
    Book::mount(Endpoint { id: ID, role }, E, WIDTH, bytes, c).unwrap()
}
fn data() -> [u8; PAGE * 2] {
    core::array::from_fn(|i| (i * 73 + 17) as u8)
}

#[test]
fn messages_burn_exactly_once() {
    let mut a = data();
    let mut b = a;
    {
        let mut tx = book(&mut a, Role::Send, Witness::default());
        let mut rx = book(&mut b, Role::Receive, Witness::default());
        let mut msg = *b"hello!";
        assert!(rx.seal(&mut msg).is_err());
        assert!(tx.seal(&mut msg[..5]).is_err());
        let f = tx.seal(&mut msg).unwrap();
        assert_ne!(&msg, b"hello!");
        let mut wrong = f;
        wrong.id.direction = Direction::Reverse;
        assert!(rx.open(&wrong, &mut msg).is_err());
        assert_eq!(rx.remaining(), 2);
        rx.open(&f, &mut msg).unwrap();
        assert_eq!(&msg, b"hello!");
        assert!(rx.open(&f, &mut msg).is_err());
        let mut next = tx.seal(&mut msg).unwrap();
        next.tag[4] ^= 1;
        let cipher = msg;
        assert!(rx.open(&next, &mut msg).is_err());
        assert_eq!(msg, cipher);
        assert_eq!(rx.remaining(), 0);
        assert_eq!(
            tx.seal(&mut msg).unwrap_err().kind(),
            ErrorKind::CounterExhausted
        );
    }
    assert_eq!(a, [0; PAGE * 2]);
    assert_eq!(b, a);
}

#[test]
fn altered_ciphertext_is_never_released() {
    for i in 0..WIDTH * 8 {
        let mut a = data();
        let mut b = a;
        let mut msg = *b"hello!";
        let frame = book(&mut a, Role::Send, Witness::default())
            .seal(&mut msg)
            .unwrap();
        msg[i / 8] ^= 1 << (i % 8);
        let altered = msg;
        assert!(book(&mut b, Role::Receive, Witness::default())
            .open(&frame, &mut msg)
            .is_err());
        assert_eq!(msg, altered);
    }
}

#[test]
fn burn_precedes_output_even_on_lost_ack_or_snapshot_restore() {
    let mut a = data();
    let mut b = a;
    let mut restored = a;
    let c = Witness::default();
    let mut stale = book(&mut b, Role::Send, c.clone());
    let mut message = *b"hello!";
    let mut interrupted = book(&mut a, Role::Send, Witness(c.0.clone(), true));
    assert!(interrupted.seal(&mut message).is_err());
    assert_eq!(interrupted.remaining(), 0);
    assert_eq!(c.0.get(), 1);
    assert!(stale.seal(&mut message).is_err());
    assert_eq!(&message, b"hello!");
    let mut fresh = book(&mut restored, Role::Send, c);
    assert_eq!(fresh.seal(&mut message).unwrap().sequence, 1);
    assert_eq!(fresh.remaining(), 0);
}

#[test]
fn extractor_matches_independent_bit_matrix() {
    let mut raw: [u8; 46] = core::array::from_fn(|i| (i * 23 + 7) as u8);
    let seed: [u8; 53] = core::array::from_fn(|i| (i * 91 + 11) as u8);
    let mut out = Zeroizing::new([0; 7]);
    let mut expected = [0; 7];
    let bit = |a: &[u8], n: usize| (a[n / 8] >> (7 - n % 8)) & 1;
    for r in 0..56 {
        for c in 0..368 {
            expected[r / 8] ^= (bit(&raw, c) & bit(&seed, 367 - c + r)) << (7 - r % 8);
        }
    }
    extract(&mut raw, &seed, Evidence { min_bits: 312, ..E }, &mut out).unwrap();
    assert_eq!(*out, expected);
    assert_eq!(raw, [0; 46]);
    for bits in [311, 369] {
        raw.fill(1);
        assert!(extract(
            &mut raw,
            &seed,
            Evidence {
                min_bits: bits,
                ..E
            },
            &mut out
        )
        .is_err());
        assert_eq!(*out, [0; 7]);
        assert_eq!(raw, [0; 46]);
    }
}

#[test]
fn malformed_books_are_rejected_and_wiped() {
    for width in [0, usize::MAX, 1] {
        let mut pages = data();
        assert!(Book::mount(
            Endpoint {
                id: ID,
                role: Role::Send
            },
            E,
            width,
            &mut pages,
            Witness::default()
        )
        .is_err());
        assert_eq!(pages, [0; PAGE * 2]);
    }
}

// Reconstruct the complete authenticated transcript using individual bits.
// No call into the implementation of either hash or header serialization.
//
// Both directions: the direction byte is the field these frames differ in
// that no other check reaches (a frame for the wrong direction is refused by
// routing before its tag is computed), so a header that wrote 0 for both
// would pass a forward transcript alone. The bytes are docs/RESILIENCE.md's:
// "a direction byte (forward 0 or reverse 1)".
#[test]
fn wire_format_and_affine_tag_match_each_page() {
    for (direction, byte) in [(Direction::Forward, 0u8), (Direction::Reverse, 1)] {
        transcript_matches(direction, byte);
    }
}

fn transcript_matches(direction: Direction, direction_byte: u8) {
    let raw = data();
    let mut sending = raw;
    let id = Identity { direction, ..ID };
    let endpoint = Endpoint {
        id,
        role: Role::Send,
    };
    let mut tx = Book::mount(endpoint, E, WIDTH, &mut sending, Witness::default()).unwrap();
    for seq in 0..2 {
        let mut msg = *b"sample";
        let frame = tx.seal(&mut msg).unwrap();
        assert_eq!(frame.id.direction, direction);
        let page = &raw[seq * PAGE..(seq + 1) * PAGE];
        for (i, b) in msg.iter().enumerate() {
            assert_eq!(*b, b"sample"[i] ^ page[i]);
        }
        let mut transcript = 17u64.to_be_bytes().to_vec();
        transcript.push(direction_byte);
        transcript.extend_from_slice(&(seq as u64).to_be_bytes());
        transcript.extend_from_slice(&6u64.to_be_bytes());
        transcript.extend_from_slice(&msg);
        let key = &page[WIDTH..PAGE - 16];
        let mut want = [0u8; 16];
        want.copy_from_slice(&page[PAGE - 16..]);
        for r in 0..128 {
            for c in 0..transcript.len() * 8 {
                let i = r + transcript.len() * 8 - 1 - c;
                let x = (transcript[c / 8] >> (7 - c % 8)) & 1;
                let y = (key[i / 8] >> (7 - i % 8)) & 1;
                want[r / 8] ^= (x & y) << (7 - r % 8);
            }
        }
        assert!(ic_core::ct::verify(&want, &frame.tag));
    }
}

#[test]
fn invalid_evidence_or_seed_length_wipes_buffers() {
    let mut out = Zeroizing::new([3; 7]);
    for e in [Evidence { batch: 0, ..E }, Evidence { source: 0, ..E }, E] {
        let mut source = [1; 256];
        let len = if e == E { 262 } else { 263 };
        assert!(extract(&mut source, &[3; 263][..len], e, &mut out).is_err());
        assert_eq!(source, [0; 256]);
        assert_eq!(*out, [0; 7]);
    }
    let mut a = data();
    assert!(Book::mount(
        Endpoint {
            id: ID,
            role: Role::Send
        },
        Evidence {
            min_bits: 1359,
            ..E
        },
        WIDTH,
        &mut a,
        Witness::default()
    )
    .is_err());
    assert_eq!(a, [0; PAGE * 2]);
}

// A book extracted in batches is mounted with their combined records, and
// only a combination that counts each batch of one source once is accepted.
#[test]
fn batch_evidence_combines_once_per_batch() {
    // Two batches of 700 bits each: neither alone covers this book's
    // 8 * 138 + 256 = 1360 bits; together they do.
    let half = Evidence { min_bits: 700, ..E };
    let next = Evidence {
        batch: E.batch + 1,
        ..half
    };
    let both = Evidence::combine(&[half, next]).unwrap();
    assert_eq!(
        both,
        Evidence {
            min_bits: 1400,
            ..E
        }
    );
    let mut a = data();
    assert!(Book::mount(
        Endpoint {
            id: ID,
            role: Role::Send
        },
        both,
        WIDTH,
        &mut a,
        Witness::default()
    )
    .is_ok());

    for refused in [
        &[][..],
        &[half, half][..],
        &[next, half][..],
        &[half, Evidence { source: 6, ..next }][..],
        &[Evidence { source: 0, ..half }][..],
        &[
            Evidence {
                min_bits: u64::MAX,
                ..half
            },
            next,
        ][..],
    ] {
        assert_eq!(
            Evidence::combine(refused).unwrap_err().kind(),
            ErrorKind::EntropyFailure
        );
    }
}

#[cfg(ic_information_only)]
#[test]
fn restricted_build_starts_closed() {
    assert!(ic_core::module::information_only());
    assert!(ic_core::module::operational().is_err());
    assert!(ic_core::entropy::fill(&mut [0; 8]).is_err());
}
