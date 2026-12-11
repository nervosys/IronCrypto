//! The post-quantum HPKE operations scrub the stack they used.
//!
//! In `std` builds `pq::setup_sender`, `setup_receiver`, `seal_in_place` and
//! `open_in_place` do their work in an inner function and call
//! `ic_core::stack_scrub` when it returns (docs/CONSTANT_TIME.md, "HMAC,
//! SHA-2 and HPKE residue"). This checks that the scrub runs, the way the
//! measurement that sized it did: the stack below the caller is painted, the
//! operation is called with one secret and then with another, and the two
//! images are compared, from 1 KiB below the frame that calls the operation
//! (6 KiB for a setup, see below) to 1 KiB short of the scrub's size.
//!
//! What differs: for opening and setting up a receiver, the recipient's key
//! (and so the encapsulated key and ciphertext, which are the caller's); for
//! sealing and setting up a sender, the encapsulation randomness. A setup's
//! own frame, above its scrub, holds the context it returns, which carries
//! the key schedule's output and is the caller's to drop: in a debug build
//! that frame and its copies reach 4 KiB below the caller, so for a setup
//! the window starts at 6 KiB.
//!
//! Every operation here leaves secret-dependent bytes in the window without
//! the scrub (x86-64, 2026-12-06); with it, none. Whether the scrub is deep
//! enough depends on the optimiser; the size was measured on release builds.

#![cfg(all(feature = "std", not(miri), not(ic_approved_only)))]

use ic_core::traits::RandomSource;
use ic_hpke::pq::{self, KeyPair, PqKem, Suite};
use std::cell::Cell;
use std::hint::black_box;

/// Bytes painted and read back below the probe.
const REGION: usize = 96 * 1024;
const PAINT: u8 = 0xA5;
/// The library's scrub size, and how far short of it the window stops.
const SCRUB: usize = 32768;
const MARGIN: usize = 1024;
/// Where the window starts for a setup, in bytes below the caller's frame:
/// below the setup's own frame and the context it returns (see above).
const SETUP_FROM: usize = 6 * 1024;

thread_local! {
    /// The address `mark` saw: just below the frame that calls the operation.
    static FLOOR: Cell<usize> = const { Cell::new(0) };
}

#[inline(never)]
fn paint() {
    let mut buf = [PAINT; REGION + 4096];
    black_box(&mut buf);
}

#[inline(never)]
fn here() -> usize {
    let marker = 0u8;
    black_box(&marker) as *const u8 as usize
}

/// Called by a probe straight before the operation.
#[inline(never)]
fn mark() {
    let at = here();
    FLOOR.with(|f| f.set(at));
}

#[inline(never)]
fn call(f: &mut dyn FnMut(usize), which: usize) {
    f(which);
}

/// Paint, call `f(which)`, and read back the `REGION` bytes below this frame.
/// Also returns how far below this frame the probe's `mark` was.
#[inline(never)]
fn image(f: &mut dyn FnMut(usize), which: usize) -> (Vec<u8>, usize) {
    let mut out = vec![0u8; REGION];
    let top = here();
    FLOOR.with(|f| f.set(0));
    paint();
    call(f, which);
    let floor = FLOOR.with(Cell::get);
    assert!(
        floor != 0 && floor < top,
        "the probe did not mark its frame"
    );
    let base = top - REGION;
    for (i, o) in out.iter_mut().enumerate() {
        // SAFETY: the address lies in this thread's stack, below the current
        // frame and inside the `REGION + 4096` bytes `paint` wrote, so it is
        // mapped and readable; nothing else writes it while this runs.
        *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
    (out, top - floor)
}

/// Bytes in `window` below the caller's frame that differ between the two
/// secrets and agree between two runs with the same one: the count and the
/// deepest.
fn secret_dependent(f: &mut dyn FnMut(usize), window: core::ops::Range<usize>) -> (usize, usize) {
    // Warm: CPU detection and the module's self-tests.
    f(0);
    f(1);
    let (a, floor) = image(f, 0);
    let (a2, floor_a2) = image(f, 0);
    let (b, floor_b) = image(f, 1);
    let (b2, floor_b2) = image(f, 1);
    assert!(
        floor == floor_a2 && floor == floor_b && floor == floor_b2,
        "the probe's frame moved between runs"
    );
    assert!(
        floor + window.end <= REGION,
        "the window runs past the paint"
    );
    let mut count = 0;
    let mut deepest = 0;
    for depth in window {
        let i = REGION - floor - depth;
        if a[i] != b[i] && a[i] == a2[i] && b[i] == b2[i] {
            count += 1;
            deepest = deepest.max(depth);
        }
    }
    (count, deepest)
}

fn check(name: &str, from: usize, f: &mut dyn FnMut(usize), failures: &mut Vec<String>) {
    let window = from..SCRUB - MARGIN;
    let (count, deepest) = secret_dependent(f, window.clone());
    if count != 0 {
        failures.push(format!(
            "{name}: {count} secret-dependent bytes {window:?} below the caller, deepest {deepest}"
        ));
    }
}

/// A source that gives the same byte every time, so that the encapsulation
/// randomness is the same on every run with the same source.
struct Fixed(u8);

impl RandomSource for Fixed {
    fn fill(&mut self, out: &mut [u8]) -> ic_core::Result<()> {
        out.fill(self.0);
        Ok(())
    }
}

const INFO: &[u8] = b"stack scrub info";
const AAD: &[u8] = b"stack scrub aad";

fn run() -> Vec<String> {
    let mut failures = Vec::new();
    let suite = Suite::CNSA;
    let keys = [
        KeyPair::from_private(PqKem::MlKem1024P384, &[0x31; 32]).unwrap(),
        KeyPair::from_private(PqKem::MlKem1024P384, &[0xc4; 32]).unwrap(),
    ];
    let bytes = [0x5au8, 0xa3];

    check(
        "setup_sender",
        SETUP_FROM,
        &mut |w| {
            let mut rng = Fixed(bytes[w]);
            mark();
            let got = pq::setup_sender(suite, keys[0].public(), INFO, &mut rng);
            drop(black_box(got.unwrap()));
        },
        &mut failures,
    );

    let mut message = [0u8; 64];
    let mut tag = [0u8; 16];
    check(
        "seal_in_place",
        MARGIN,
        &mut |w| {
            let mut rng = Fixed(bytes[w]);
            message = [0x77; 64];
            mark();
            let got = pq::seal_in_place(
                suite,
                keys[0].public(),
                INFO,
                AAD,
                &mut message,
                &mut tag,
                &mut rng,
            );
            black_box(got.unwrap());
        },
        &mut failures,
    );

    // A message sealed to each key, to open with it.
    let sealed: Vec<_> = keys
        .iter()
        .map(|k| {
            let mut m = [0x77u8; 64];
            let mut t = [0u8; 16];
            let enc =
                pq::seal_in_place(suite, k.public(), INFO, AAD, &mut m, &mut t, &mut Fixed(9))
                    .unwrap();
            (enc, m, t)
        })
        .collect();

    check(
        "setup_receiver",
        SETUP_FROM,
        &mut |w| {
            let enc = sealed[w].0.as_bytes();
            mark();
            let got = pq::setup_receiver(suite, enc, &keys[w], INFO);
            drop(black_box(got.unwrap()));
        },
        &mut failures,
    );

    check(
        "open_in_place",
        MARGIN,
        &mut |w| {
            let (enc, m, t) = &sealed[w];
            message = *m;
            mark();
            pq::open_in_place(suite, &keys[w], enc.as_bytes(), INFO, AAD, &mut message, t).unwrap();
            black_box(&message);
        },
        &mut failures,
    );

    // PSK mode operations scrub the stack just as base mode does.
    let psks = [[0x41u8; 32], [0xb6u8; 32]];
    let psk_id = b"stack-scrub-psk";
    check(
        "seal_psk_in_place",
        MARGIN,
        &mut |w| {
            let mut rng = Fixed(bytes[w]);
            message = [0x77; 64];
            mark();
            let got = pq::seal_psk_in_place(
                suite,
                keys[0].public(),
                INFO,
                &psks[w],
                psk_id,
                AAD,
                &mut message,
                &mut tag,
                &mut rng,
            );
            black_box(got.unwrap());
        },
        &mut failures,
    );

    let sealed_psk: Vec<_> = keys
        .iter()
        .zip(psks.iter())
        .map(|(k, psk)| {
            let mut m = [0x77u8; 64];
            let mut t = [0u8; 16];
            let enc = pq::seal_psk_in_place(
                suite,
                k.public(),
                INFO,
                psk,
                psk_id,
                AAD,
                &mut m,
                &mut t,
                &mut Fixed(9),
            )
            .unwrap();
            (enc, m, t)
        })
        .collect();

    check(
        "open_psk_in_place",
        MARGIN,
        &mut |w| {
            let (enc, m, t) = &sealed_psk[w];
            message = *m;
            mark();
            pq::open_psk_in_place(
                suite,
                &keys[w],
                enc.as_bytes(),
                INFO,
                &psks[w],
                psk_id,
                AAD,
                &mut message,
                t,
            )
            .unwrap();
            black_box(&message);
        },
        &mut failures,
    );

    // MLKEM768-P256 one-shots scrub the stack too.
    let suite768 = Suite::new(
        PqKem::MlKem768P256,
        ic_hpke::Kdf::Sha256,
        ic_hpke::Aead::Aes128Gcm,
    );
    let keys768 = [
        KeyPair::from_private(PqKem::MlKem768P256, &[0x31; 32]).unwrap(),
        KeyPair::from_private(PqKem::MlKem768P256, &[0xc4; 32]).unwrap(),
    ];
    check(
        "seal_in_place (mlkem768-p256)",
        MARGIN,
        &mut |w| {
            let mut rng = Fixed(bytes[w]);
            message = [0x77; 64];
            mark();
            let got = pq::seal_in_place(
                suite768,
                keys768[0].public(),
                INFO,
                AAD,
                &mut message,
                &mut tag,
                &mut rng,
            );
            black_box(got.unwrap());
        },
        &mut failures,
    );

    // One-stage SHAKE128 (MLKEM768-P256 + AES-256-GCM) and SHAKE256
    // (X-Wing + ChaCha20-Poly1305) suites scrub the stack in Base and PSK modes.
    let keys_xwing = [
        KeyPair::from_private(PqKem::XWing, &[0x31; 32]).unwrap(),
        KeyPair::from_private(PqKem::XWing, &[0xc4; 32]).unwrap(),
    ];
    for (label, os_suite, os_keys) in [
        (
            "shake128",
            Suite::new(
                PqKem::MlKem768P256,
                ic_hpke::Kdf::Shake128,
                ic_hpke::Aead::Aes256Gcm,
            ),
            &keys768,
        ),
        (
            "shake256",
            Suite::new(
                PqKem::XWing,
                ic_hpke::Kdf::Shake256,
                ic_hpke::Aead::ChaCha20Poly1305,
            ),
            &keys_xwing,
        ),
    ] {
        check(
            &format!("setup_sender ({label})"),
            SETUP_FROM,
            &mut |w| {
                let mut rng = Fixed(bytes[w]);
                mark();
                let got = pq::setup_sender(os_suite, os_keys[0].public(), INFO, &mut rng);
                drop(black_box(got.unwrap()));
            },
            &mut failures,
        );
        check(
            &format!("seal_in_place ({label})"),
            MARGIN,
            &mut |w| {
                let mut rng = Fixed(bytes[w]);
                message = [0x77; 64];
                mark();
                let got = pq::seal_in_place(
                    os_suite,
                    os_keys[0].public(),
                    INFO,
                    AAD,
                    &mut message,
                    &mut tag,
                    &mut rng,
                );
                black_box(got.unwrap());
            },
            &mut failures,
        );
        let os_sealed: Vec<_> = os_keys
            .iter()
            .map(|k| {
                let mut m = [0x77u8; 64];
                let mut t = [0u8; 16];
                let enc = pq::seal_in_place(
                    os_suite,
                    k.public(),
                    INFO,
                    AAD,
                    &mut m,
                    &mut t,
                    &mut Fixed(9),
                )
                .unwrap();
                (enc, m, t)
            })
            .collect();
        check(
            &format!("setup_receiver ({label})"),
            SETUP_FROM,
            &mut |w| {
                let enc = os_sealed[w].0.as_bytes();
                mark();
                let got = pq::setup_receiver(os_suite, enc, &os_keys[w], INFO);
                drop(black_box(got.unwrap()));
            },
            &mut failures,
        );
        check(
            &format!("open_in_place ({label})"),
            MARGIN,
            &mut |w| {
                let (enc, m, t) = &os_sealed[w];
                message = *m;
                mark();
                pq::open_in_place(
                    os_suite,
                    &os_keys[w],
                    enc.as_bytes(),
                    INFO,
                    AAD,
                    &mut message,
                    t,
                )
                .unwrap();
                black_box(&message);
            },
            &mut failures,
        );
        check(
            &format!("seal_psk_in_place ({label})"),
            MARGIN,
            &mut |w| {
                let mut rng = Fixed(bytes[w]);
                message = [0x77; 64];
                mark();
                let got = pq::seal_psk_in_place(
                    os_suite,
                    os_keys[0].public(),
                    INFO,
                    &psks[w],
                    psk_id,
                    AAD,
                    &mut message,
                    &mut tag,
                    &mut rng,
                );
                black_box(got.unwrap());
            },
            &mut failures,
        );
        let os_sealed_psk: Vec<_> = os_keys
            .iter()
            .zip(psks.iter())
            .map(|(k, psk)| {
                let mut m = [0x77u8; 64];
                let mut t = [0u8; 16];
                let enc = pq::seal_psk_in_place(
                    os_suite,
                    k.public(),
                    INFO,
                    psk,
                    psk_id,
                    AAD,
                    &mut m,
                    &mut t,
                    &mut Fixed(9),
                )
                .unwrap();
                (enc, m, t)
            })
            .collect();
        check(
            &format!("open_psk_in_place ({label})"),
            MARGIN,
            &mut |w| {
                let (enc, m, t) = &os_sealed_psk[w];
                message = *m;
                mark();
                pq::open_psk_in_place(
                    os_suite,
                    &os_keys[w],
                    enc.as_bytes(),
                    INFO,
                    &psks[w],
                    psk_id,
                    AAD,
                    &mut message,
                    t,
                )
                .unwrap();
                black_box(&message);
            },
            &mut failures,
        );
    }

    // Two-stage HKDF-SHA512 (MLKEM1024-P384 + AES-256-GCM) scrubs the stack in
    // Base and PSK modes.
    let suite_sha512 = Suite::new(
        PqKem::MlKem1024P384,
        ic_hpke::Kdf::Sha512,
        ic_hpke::Aead::Aes256Gcm,
    );
    check(
        "setup_sender (sha512)",
        SETUP_FROM,
        &mut |w| {
            let mut rng = Fixed(bytes[w]);
            mark();
            let got = pq::setup_sender(suite_sha512, keys[0].public(), INFO, &mut rng);
            drop(black_box(got.unwrap()));
        },
        &mut failures,
    );
    check(
        "seal_in_place (sha512)",
        MARGIN,
        &mut |w| {
            let mut rng = Fixed(bytes[w]);
            message = [0x77; 64];
            mark();
            let got = pq::seal_in_place(
                suite_sha512,
                keys[0].public(),
                INFO,
                AAD,
                &mut message,
                &mut tag,
                &mut rng,
            );
            black_box(got.unwrap());
        },
        &mut failures,
    );
    let sha512_sealed: Vec<_> = keys
        .iter()
        .map(|k| {
            let mut m = [0x77u8; 64];
            let mut t = [0u8; 16];
            let enc = pq::seal_in_place(
                suite_sha512,
                k.public(),
                INFO,
                AAD,
                &mut m,
                &mut t,
                &mut Fixed(9),
            )
            .unwrap();
            (enc, m, t)
        })
        .collect();
    check(
        "setup_receiver (sha512)",
        SETUP_FROM,
        &mut |w| {
            let enc = sha512_sealed[w].0.as_bytes();
            mark();
            let got = pq::setup_receiver(suite_sha512, enc, &keys[w], INFO);
            drop(black_box(got.unwrap()));
        },
        &mut failures,
    );
    check(
        "open_in_place (sha512)",
        MARGIN,
        &mut |w| {
            let (enc, m, t) = &sha512_sealed[w];
            message = *m;
            mark();
            pq::open_in_place(
                suite_sha512,
                &keys[w],
                enc.as_bytes(),
                INFO,
                AAD,
                &mut message,
                t,
            )
            .unwrap();
            black_box(&message);
        },
        &mut failures,
    );
    check(
        "seal_psk_in_place (sha512)",
        MARGIN,
        &mut |w| {
            let mut rng = Fixed(bytes[w]);
            message = [0x77; 64];
            mark();
            let got = pq::seal_psk_in_place(
                suite_sha512,
                keys[0].public(),
                INFO,
                &psks[w],
                psk_id,
                AAD,
                &mut message,
                &mut tag,
                &mut rng,
            );
            black_box(got.unwrap());
        },
        &mut failures,
    );
    let sha512_sealed_psk: Vec<_> = keys
        .iter()
        .zip(psks.iter())
        .map(|(k, psk)| {
            let mut m = [0x77u8; 64];
            let mut t = [0u8; 16];
            let enc = pq::seal_psk_in_place(
                suite_sha512,
                k.public(),
                INFO,
                psk,
                psk_id,
                AAD,
                &mut m,
                &mut t,
                &mut Fixed(9),
            )
            .unwrap();
            (enc, m, t)
        })
        .collect();
    check(
        "open_psk_in_place (sha512)",
        MARGIN,
        &mut |w| {
            let (enc, m, t) = &sha512_sealed_psk[w];
            message = *m;
            mark();
            pq::open_psk_in_place(
                suite_sha512,
                &keys[w],
                enc.as_bytes(),
                INFO,
                &psks[w],
                psk_id,
                AAD,
                &mut message,
                t,
            )
            .unwrap();
            black_box(&message);
        },
        &mut failures,
    );

    // Export-only (0xFFFF) suites scrub the stack for both two-stage
    // (HKDF-SHA512) and one-stage (SHAKE128, SHAKE256) KDFs in Base and PSK modes.
    for (label, exp_suite, exp_keys) in [
        (
            "export-only sha512",
            Suite::new(
                PqKem::MlKem1024P384,
                ic_hpke::Kdf::Sha512,
                ic_hpke::Aead::ExportOnly,
            ),
            &keys,
        ),
        (
            "export-only shake128",
            Suite::new(
                PqKem::MlKem768P256,
                ic_hpke::Kdf::Shake128,
                ic_hpke::Aead::ExportOnly,
            ),
            &keys768,
        ),
        (
            "export-only shake256",
            Suite::new(
                PqKem::XWing,
                ic_hpke::Kdf::Shake256,
                ic_hpke::Aead::ExportOnly,
            ),
            &keys_xwing,
        ),
    ] {
        check(
            &format!("setup_sender ({label})"),
            SETUP_FROM,
            &mut |w| {
                let mut rng = Fixed(bytes[w]);
                mark();
                let got = pq::setup_sender(exp_suite, exp_keys[0].public(), INFO, &mut rng);
                drop(black_box(got.unwrap()));
            },
            &mut failures,
        );
        let exp_encs: Vec<_> = exp_keys
            .iter()
            .map(|k| {
                pq::setup_sender(exp_suite, k.public(), INFO, &mut Fixed(9))
                    .unwrap()
                    .0
            })
            .collect();
        check(
            &format!("setup_receiver ({label})"),
            SETUP_FROM,
            &mut |w| {
                let enc = exp_encs[w].as_bytes();
                mark();
                let got = pq::setup_receiver(exp_suite, enc, &exp_keys[w], INFO);
                drop(black_box(got.unwrap()));
            },
            &mut failures,
        );
        check(
            &format!("setup_sender_psk ({label})"),
            SETUP_FROM,
            &mut |w| {
                let mut rng = Fixed(bytes[w]);
                mark();
                let got = pq::setup_sender_psk(
                    exp_suite,
                    exp_keys[0].public(),
                    INFO,
                    &psks[w],
                    psk_id,
                    &mut rng,
                );
                drop(black_box(got.unwrap()));
            },
            &mut failures,
        );
        let exp_encs_psk: Vec<_> = exp_keys
            .iter()
            .zip(psks.iter())
            .map(|(k, psk)| {
                pq::setup_sender_psk(exp_suite, k.public(), INFO, psk, psk_id, &mut Fixed(9))
                    .unwrap()
                    .0
            })
            .collect();
        check(
            &format!("setup_receiver_psk ({label})"),
            SETUP_FROM,
            &mut |w| {
                let enc = exp_encs_psk[w].as_bytes();
                mark();
                let got =
                    pq::setup_receiver_psk(exp_suite, enc, &exp_keys[w], INFO, &psks[w], psk_id);
                drop(black_box(got.unwrap()));
            },
            &mut failures,
        );
    }
    failures
}

#[test]
fn pq_operations_leave_no_secret_dependent_stack_below_the_caller() {
    // A thread of its own, so that the stack is large enough whatever the
    // test runner's default, and nothing else runs on it.
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "{failures:#?}");
}
