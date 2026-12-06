//! Peak stack use per operation, measured by painting.
//!
//! A thread with a large stack fills a megabyte below its current frame with a
//! known byte, runs one operation through a call that cannot be inlined, and
//! then scans upward from the bottom of the painted region for the first byte
//! that changed. The distance from there to the frame the operation was called
//! from is its high-water mark, to the byte. An empty operation is measured the
//! same way and subtracted, so the figure excludes the harness's own call.
//!
//! This is a lower bound on what a caller must provide, in the same sense the
//! "smallest stack that completes" probe is: a byte written with the paint
//! value itself is invisible. The probability of that being the deepest write
//! is small but not zero, so treat the figures as accurate to a few bytes.
//!
//! Probing for the smallest thread stack that completes is the other method,
//! and on Linux it is accurate to a 4 KiB page. On Windows a thread's stack is
//! reserved in 64 KiB units, so it is not usable there; painting is
//! byte-granular on both.
//!
//! The operations are the library's public entry points with fixed inputs.
//! Each is also timed, so a change to stack use can be read beside what it
//! cost: the mean over a batch, best of several batches.

use std::hint::black_box;
use std::time::Instant;

/// How much of the stack is painted. Larger than any operation measured here.
const PAINT: usize = 1 << 20;
const BYTE: u8 = 0xA5;

#[inline(never)]
fn paint() {
    let mut buf = [BYTE; PAINT];
    black_box(&mut buf);
}

#[inline(never)]
fn here() -> usize {
    let marker = 0u8;
    black_box(&marker) as *const u8 as usize
}

#[inline(never)]
fn call(f: &mut dyn FnMut()) {
    f();
}

#[inline(never)]
fn high_water(f: &mut dyn FnMut()) -> usize {
    let top = here();
    paint();
    call(f);
    // `paint` and `here` are called from the same depth, so the painted buffer
    // ends at about `top` and starts about `PAINT` below it. Scanning starts a
    // page above that start, which keeps it inside the paint whatever the
    // exact frame layout; it caps a measurement at `PAINT` less a page.
    let bottom = top - PAINT + 4096;
    let mut deepest = top;
    for addr in bottom..top {
        // SAFETY: the range lies within this thread's stack, below the current
        // frame, and was committed by `paint`, which wrote every byte of it.
        let byte = unsafe { core::ptr::read_volatile(addr as *const u8) };
        if byte != BYTE {
            deepest = addr;
            break;
        }
    }
    top - deepest
}

fn measure(f: &mut dyn FnMut()) -> usize {
    let baseline = high_water(&mut || {});
    high_water(f).saturating_sub(baseline)
}

/// Mean microseconds per call over a batch, best of five batches.
fn time(f: &mut dyn FnMut(), per_batch: u32) -> f64 {
    let mut best = f64::INFINITY;
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..per_batch {
            f();
        }
        let us = start.elapsed().as_secs_f64() * 1e6 / per_batch as f64;
        best = best.min(us);
    }
    best
}

fn row(name: &str, f: &mut dyn FnMut(), per_batch: u32) {
    let bytes = measure(f);
    let us = time(f, per_batch);
    println!(
        "{name:<28} {bytes:>8} B  {kib:>7.1} KiB  {us:>10.2} us",
        kib = bytes as f64 / 1024.0
    );
}

macro_rules! mldsa_rows {
    ($name:literal, $m:path) => {{
        use $m as m;
        let xi = [0x5au8; 32];
        let mut pk = [0u8; m::PUBLIC_KEY_LEN];
        let mut sk = [0u8; m::SECRET_KEY_LEN];
        assert!(m::keygen(&xi, &mut pk, &mut sk));
        let mut sig = [0u8; m::SIGNATURE_LEN];
        assert!(m::sign(&sk, b"stack", b"", &[7u8; 32], &mut sig));
        assert!(m::verify(&pk, b"stack", b"", &sig));

        // Signing time depends on how many attempts a message needs, which
        // varies by several times between messages. Keygen includes a signature
        // for its consistency test, so it varies too. Both cycle through 64
        // inputs, and a batch is 64 calls, so every batch times the same set.
        let mut n = 0u8;
        row(
            concat!($name, " keygen"),
            &mut || {
                n = n.wrapping_add(1) % 64;
                let mut pk = [0u8; m::PUBLIC_KEY_LEN];
                let mut sk = [0u8; m::SECRET_KEY_LEN];
                let mut seed = xi;
                seed[0] = n;
                assert!(m::keygen(black_box(&seed), &mut pk, &mut sk));
                black_box((&pk, &sk));
            },
            64,
        );
        row(
            concat!($name, " sign"),
            &mut || {
                n = n.wrapping_add(1) % 64;
                let mut out = [0u8; m::SIGNATURE_LEN];
                assert!(m::sign(black_box(&sk), &[n], b"", &[7u8; 32], &mut out));
                black_box(&out);
            },
            64,
        );
        row(
            concat!($name, " verify"),
            &mut || {
                assert!(m::verify(black_box(&pk), b"stack", b"", black_box(&sig)));
            },
            128,
        );

        // The allocation-free entry points, on the same inputs: with `std`
        // they take the path a build without `std` takes.
        row(
            concat!($name, " keygen streamed"),
            &mut || {
                n = n.wrapping_add(1) % 64;
                let mut pk = [0u8; m::PUBLIC_KEY_LEN];
                let mut sk = [0u8; m::SECRET_KEY_LEN];
                let mut seed = xi;
                seed[0] = n;
                assert!(m::keygen_streamed(black_box(&seed), &mut pk, &mut sk));
                black_box((&pk, &sk));
            },
            64,
        );
        row(
            concat!($name, " sign streamed"),
            &mut || {
                n = n.wrapping_add(1) % 64;
                let mut out = [0u8; m::SIGNATURE_LEN];
                assert!(m::sign_streamed(
                    black_box(&sk),
                    &[n],
                    b"",
                    &[7u8; 32],
                    &mut out
                ));
                black_box(&out);
            },
            64,
        );
        row(
            concat!($name, " verify streamed"),
            &mut || {
                assert!(m::verify_streamed(
                    black_box(&pk),
                    b"stack",
                    b"",
                    black_box(&sig)
                ));
            },
            128,
        );
    }};
}

/// Deterministic bytes standing in for an RNG, so runs are comparable.
struct Counter(u8);

impl ic_core::traits::RandomSource for Counter {
    fn fill(&mut self, buf: &mut [u8]) -> ic_core::Result<()> {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_mul(29).wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
}

macro_rules! mlkem_rows {
    ($name:literal, $m:ident, $t:ident) => {{
        use ic_mlkem::$m::{self as m, $t as Kem};
        let mut ek = [0u8; m::ENCAPS_KEY_LEN];
        let mut dk = [0u8; m::DECAPS_KEY_LEN];
        Kem::keygen_deterministic(&[1u8; 32], &[2u8; 32], &mut ek, &mut dk).unwrap();
        let mut ct = [0u8; m::CIPHERTEXT_LEN];
        let mut ss = [0u8; m::SHARED_SECRET_LEN];
        Kem::encapsulate_deterministic(&[3u8; 32], &ek, &mut ct, &mut ss).unwrap();

        // The deterministic forms do the same work as the randomised ones
        // without an RNG in the measurement; validation and the pairwise test
        // are measured through `keygen` and `encapsulate` below.
        let mut n = 0u8;
        row(
            concat!($name, " keygen"),
            &mut || {
                n = n.wrapping_add(1);
                let mut ek = [0u8; m::ENCAPS_KEY_LEN];
                let mut dk = [0u8; m::DECAPS_KEY_LEN];
                let mut rng = Counter(n);
                Kem::keygen(&mut rng, &mut ek, &mut dk).expect("keygen");
                black_box((&ek, &dk));
            },
            500,
        );
        row(
            concat!($name, " encapsulate"),
            &mut || {
                n = n.wrapping_add(1);
                let mut ct = [0u8; m::CIPHERTEXT_LEN];
                let mut ss = [0u8; m::SHARED_SECRET_LEN];
                let mut rng = Counter(n);
                Kem::encapsulate(&mut rng, black_box(&ek), &mut ct, &mut ss).expect("encapsulate");
                black_box((&ct, &ss));
            },
            1000,
        );
        row(
            concat!($name, " decapsulate"),
            &mut || {
                let mut ss = [0u8; m::SHARED_SECRET_LEN];
                Kem::decapsulate(black_box(&dk), black_box(&ct), &mut ss).expect("decapsulate");
                black_box(&ss);
            },
            1000,
        );
    }};
}

/// Signing and verification for one curve. The first row is measured on the
/// first use of the curve in the process, so its stack figure includes
/// building any precomputed table; run the group on its own to see that.
macro_rules! sig_rows {
    ($name:literal, $s:ty) => {{
        use ic_core::traits::SignatureScheme as S;
        let mut sk = [0x11u8; 66];
        sk[0] = 0;
        let sk = &sk[66 - <$s as S>::PRIVATE_KEY_LEN..];
        let mut pk = [0u8; 160];
        let pk = &mut pk[..<$s as S>::PUBLIC_KEY_LEN];
        let mut sig = [0u8; 160];
        let sig = &mut sig[..<$s as S>::SIGNATURE_LEN];
        row(
            concat!($name, " sign, first"),
            &mut || {
                let mut out = [0u8; 160];
                <$s as S>::sign(
                    black_box(sk),
                    b"stack",
                    &mut out[..<$s as S>::SIGNATURE_LEN],
                )
                .expect("sign");
                black_box(&out);
            },
            200,
        );
        <$s as S>::public_key(sk, pk).expect("public key");
        <$s as S>::sign(sk, b"stack", sig).expect("sign");
        let (pk, sig) = (&*pk, &*sig);
        row(
            concat!($name, " verify"),
            &mut || {
                <$s as S>::verify(black_box(pk), b"stack", black_box(sig)).expect("verify");
            },
            200,
        );
    }};
}

/// RSA at one modulus size: the key types' sizes, then each operation through
/// its public entry point. The key comes from `generate` with a fixed seed;
/// sizes this build does not take are skipped with a note.
fn rsa_rows(bits: usize) {
    use ic_rsa::{OaepSha256, Pkcs1Sha256, PssSha256, RsaPrivateKey, RsaPublicKey};
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[bits as u8; 32], b"stack rsa").unwrap();
    let Ok(key) = ic_rsa::generate(bits, &mut rng) else {
        println!("RSA-{bits}: not supported by this build");
        return;
    };
    let size = key.size();
    let mut n = vec![0u8; size];
    key.public_key().modulus_bytes(&mut n).unwrap();
    let mut sig = vec![0u8; size];
    Pkcs1Sha256::sign(&key, b"stack", &mut sig).unwrap();
    let mut pss = vec![0u8; size];
    PssSha256::sign(&key, b"stack", &mut rng, &mut pss).unwrap();
    let mut ct = vec![0u8; size];
    OaepSha256::encrypt(key.public_key(), b"stack", b"", &mut rng, &mut ct).unwrap();
    let pk = key.public_key();
    println!(
        "RSA-{bits}: size_of RsaPublicKey {} B, RsaPrivateKey {} B",
        core::mem::size_of::<RsaPublicKey>(),
        core::mem::size_of::<RsaPrivateKey>()
    );
    let name = |op: &str| format!("RSA-{bits} {op}");
    row(
        &name("parse public"),
        &mut || {
            black_box(RsaPublicKey::from_components(black_box(&n), 65537).unwrap());
        },
        2000,
    );
    row(
        &name("pkcs1 sign"),
        &mut || {
            let mut out = [0u8; 1024];
            Pkcs1Sha256::sign(black_box(&key), b"stack", &mut out[..size]).unwrap();
            black_box(&out);
        },
        20,
    );
    row(
        &name("pkcs1 verify"),
        &mut || Pkcs1Sha256::verify(black_box(pk), b"stack", black_box(&sig)).unwrap(),
        500,
    );
    row(
        &name("pss sign"),
        &mut || {
            let mut out = [0u8; 1024];
            let mut r = ironcrypto::drbg::Rng::from_entropy(&[7u8; 32], b"pss").unwrap();
            PssSha256::sign(black_box(&key), b"stack", &mut r, &mut out[..size]).unwrap();
            black_box(&out);
        },
        20,
    );
    row(
        &name("pss verify"),
        &mut || PssSha256::verify(black_box(pk), b"stack", black_box(&pss)).unwrap(),
        500,
    );
    row(
        &name("oaep encrypt"),
        &mut || {
            let mut out = [0u8; 1024];
            let mut r = ironcrypto::drbg::Rng::from_entropy(&[8u8; 32], b"oaep").unwrap();
            OaepSha256::encrypt(black_box(pk), b"stack", b"", &mut r, &mut out[..size]).unwrap();
            black_box(&out);
        },
        500,
    );
    row(
        &name("oaep decrypt"),
        &mut || {
            let mut out = [0u8; 1024];
            let max = OaepSha256::max_message_len(size);
            OaepSha256::decrypt(black_box(&key), black_box(&ct), b"", &mut out[..max]).unwrap();
            black_box(&out);
        },
        20,
    );
    row(
        &name("generate"),
        &mut || {
            black_box(ic_rsa::generate(bits, &mut rng).unwrap());
        },
        1,
    );
}

pub fn run() {
    // `stack [mldsa] [mlkem] [ec] [hmac] [rsa]`: groups to run, all of them by default.
    let which: Vec<String> = std::env::args().skip(2).collect();
    let wants = move |group: &str| which.is_empty() || which.iter().any(|w| w == group);
    let worker = std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || {
            println!(
                "{:<28} {:>10}  {:>11}  {:>13}",
                "operation", "peak", "", "time"
            );
            if wants("mldsa") {
                mldsa_rows!("ML-DSA-44", ic_mldsa::sign44);
                mldsa_rows!("ML-DSA-65", ic_mldsa::sign);
                mldsa_rows!("ML-DSA-87", ic_mldsa::sign87);
            }
            if wants("mlkem") {
                mlkem_rows!("ML-KEM-512", kem512, MlKem512);
                mlkem_rows!("ML-KEM-768", kem, MlKem768);
                mlkem_rows!("ML-KEM-1024", kem1024, MlKem1024);
            }
            if wants("hmac") {
                use ic_core::traits::{Kdf, Mac};
                let msg = [0x42u8; 200];
                let short_key = [0x0bu8; 32];
                let long_key = [0x0bu8; 200];
                row(
                    "HMAC-SHA256, 200 B",
                    &mut || {
                        black_box(ic_mac::HmacSha256::mac(black_box(&short_key), &msg).ok());
                    },
                    20_000,
                );
                row(
                    "HMAC-SHA384, 200 B",
                    &mut || {
                        black_box(ic_mac::HmacSha384::mac(black_box(&short_key), &msg).ok());
                    },
                    20_000,
                );
                row(
                    "HMAC-SHA384, long key",
                    &mut || {
                        black_box(ic_mac::HmacSha384::mac(black_box(&long_key), &msg).ok());
                    },
                    20_000,
                );
                row(
                    "HKDF-SHA384, 48 B",
                    &mut || {
                        let mut out = [0u8; 48];
                        ic_kdf::hkdf::Hkdf::<ic_mac::HmacSha384>::derive(
                            black_box(&short_key),
                            b"salt",
                            b"info",
                            &mut out,
                        )
                        .expect("hkdf");
                        black_box(&out);
                    },
                    20_000,
                );
            }
            if wants("ec") {
                sig_rows!("ECDSA P-256", ic_ec::p256::EcdsaP256Sha256);
                sig_rows!("ECDSA P-384", ic_ec::p384::EcdsaP384Sha384);
                sig_rows!("ECDSA P-521", ic_ec::p521::EcdsaP521Sha512);
                sig_rows!("Ed25519", ic_ec::ed25519::Ed25519);
            }
            if wants("rsa") {
                for bits in [2048, 3072, 4096, 6144, 8192] {
                    rsa_rows(bits);
                }
            }
        })
        .expect("spawn measurement thread");
    worker.join().expect("measurement thread");
}
