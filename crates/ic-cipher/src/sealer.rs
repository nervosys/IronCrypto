//! An AEAD that chooses its own nonces.
//!
//! Every [`Aead`] takes a nonce from its caller, and under AES-GCM or
//! ChaCha20-Poly1305 a nonce used twice under one key is catastrophic: GCM
//! leaks its authentication subkey, ChaCha20 XORs the two plaintexts. The rule
//! is easy to state and easy to break, because nothing in `seal_detached`'s
//! signature tells you that the bytes you pass it are the dangerous ones.
//!
//! [`Sealer`] takes the nonce out of the caller's hands. It builds each one as
//! SP 800-38D section 8.2.1's deterministic construction does: a 4-byte fixed
//! field naming the sender, then a 64-bit invocation counter, big-endian. It
//! returns the nonce it used, so the receiver can be sent it. It refuses rather
//! than wrap when the counter runs out.
//!
//! [`Opener`] is the receiving side. It accepts only the sender's fixed field
//! and only counters it has not passed, so a replayed or reordered message is
//! refused before the AEAD runs.
//!
//! ```
//! use ic_cipher::{Aes256Gcm, sealer::{Opener, Sealer}};
//!
//! // A key for this session only: from a key exchange and a KDF, not a constant.
//! let key = [0x2a; 32];
//! let mut tx = Sealer::<Aes256Gcm>::new(&key, *b"c->s")?;
//! let mut rx = Opener::<Aes256Gcm>::new(&key, *b"c->s")?;
//!
//! let mut msg = *b"ship it";
//! let mut tag = [0u8; 16];
//! let nonce = tx.seal(b"header", &mut msg, &mut tag)?;
//! rx.open(&nonce, b"header", &mut msg, &tag)?;
//! assert_eq!(&msg, b"ship it");
//!
//! // The same message again is a replay, and is refused.
//! assert!(rx.open(&nonce, b"header", &mut msg, &tag).is_err());
//! # Ok::<(), ic_core::Error>(())
//! ```
//!
//! ## What the counter cannot know
//!
//! A counter is unique only within the object that holds it. Two `Sealer`s on
//! the same key and fixed field both start at zero and reuse every nonce, and a
//! process that restarts and builds a new one does the same. So:
//!
//! - **Use a key that lives no longer than its `Sealer`**: one derived for the
//!   session, as TLS 1.3 and HPKE do. A long-lived key needs the counter
//!   persisted and restored with [`Sealer::resume`], or a nonce-misuse-resistant
//!   AEAD such as AES-256-GCM-SIV.
//! - **Give every sender under one key its own fixed field**, such as one per
//!   direction. Better still, give each direction its own key.
//!
//! ## At-rest stores: derive a key per session
//!
//! A store that persists its counter breaks when the machine is restored from a
//! backup or cloned: the copy resumes from a counter the original has already
//! passed, and both seal under one key. Under GCM that leaks the authentication
//! subkey and allows forgery.
//!
//! [`Sealer::derive`] removes the hazard instead of managing the counter. It
//! draws a fresh 32-byte salt from the caller's [`RandomSource`], derives a
//! session key from the master key with HKDF-SHA-384, and runs the counter
//! nonces under that key. Keep the [`Salt`] beside what the sealer wrote;
//! [`Opener::derive`] takes the master key, the salt and the label and reads it
//! back. Each time the store opens for writing, whether first, after a restart
//! or after a restore, it calls `derive` again and gets a new key with its
//! counter at zero.
//!
//! ```
//! use ic_cipher::{Aes256Gcm, sealer::{Opener, Sealer}};
//! use ic_core::entropy::OsEntropy;
//! use ic_kdf::Hkdf;
//! use ic_mac::HmacSha384;
//!
//! let master = [0x2a; 32]; // from a secret store, never a constant
//! let mut rng = OsEntropy;
//! let (mut tx, salt) =
//!     Sealer::<Aes256Gcm>::derive::<Hkdf<HmacSha384>>(&master, &mut rng, b"chat-store/v1")?;
//!
//! let mut msg = *b"stored";
//! let mut tag = [0u8; 16];
//! let nonce = tx.seal(b"row 7", &mut msg, &mut tag)?;
//! // Persist `salt`, `nonce`, the ciphertext and the tag together.
//!
//! let mut rx =
//!     Opener::<Aes256Gcm>::derive::<Hkdf<HmacSha384>>(&master, &salt, b"chat-store/v1")?;
//! rx.open(&nonce, b"row 7", &mut msg, &tag)?;
//! assert_eq!(&msg, b"stored");
//! # Ok::<(), ic_core::Error>(())
//! ```
//!
//! ### Security argument
//!
//! - The session key is `HKDF-SHA-384(salt, master, info)` with `info` the
//!   concatenation of three fields, each prefixed by its length as two
//!   big-endian bytes: a fixed crate label, the AEAD's identifier, and the
//!   caller's label. The framing means no label can be read as spilling into
//!   the next field, so `("ab", "c")` and `("a", "bc")` style confusions give
//!   different keys; the identifier stops a key made for one AEAD being the
//!   prefix of one for another.
//! - A restored or cloned copy derives a new salt, so it derives a different
//!   key, and nonces under different keys cannot collide in the sense that
//!   matters. The one way it repeats a key is a salt collision: with 256
//!   random bits, about `opens^2 / 2^257` for `opens` derivations under one
//!   master key and label.
//! - Within one derived key the guarantee is that of deterministic-nonce GCM
//!   (SP 800-38D section 8.3 caps the invocations under a key at 2^32): rotate,
//!   by deriving again, well before that.
//! - The master key never encrypts. It is only HKDF input, so every message
//!   is sealed under a short-lived key and compromise of one session key does
//!   not give the master key.
//! - The salt is not secret and needs no integrity protection beyond what the
//!   key derivation gives: a changed salt, label or master key derives a
//!   different key and every open fails authentication.
//! - The derived key is held in [`Zeroizing`] and erased once the AEAD has
//!   expanded it.
//!
//! `derive` is generic over the KDF only because `ic-kdf` itself depends on
//! this crate, so this crate cannot name HKDF. It accepts HKDF-SHA-384 and
//! refuses any other KDF with [`ErrorKind::Unsupported`]: SHA-384 is the CNSA
//! choice and a caller should not have to pick.
//!
//! The 12-byte nonce is required: it is the length every AEAD here takes and
//! the one SP 800-38D's construction is defined for.

use core::fmt;
use ic_core::traits::{Aead, Kdf, RandomSource};
#[cfg(doc)]
use ic_core::ErrorKind;
use ic_core::{ensure, Result, Zeroizing};

/// The nonce length a sealer builds: a 4-byte fixed field and an 8-byte counter.
pub const NONCE_LEN: usize = 12;

/// The fixed field's length.
pub const FIXED_LEN: usize = 4;

/// The length of the salt [`Sealer::derive`] draws.
pub const SALT_LEN: usize = 32;

/// The salt a derived session key was made with; keep it beside the data.
pub type Salt = [u8; SALT_LEN];

/// The longest label [`Sealer::derive`] takes, in bytes.
pub const MAX_LABEL_LEN: usize = 256;

/// The fixed field of a derived sealer. The key is unique to the session, so
/// this only has to agree between the two sides.
const DERIVED_FIXED: [u8; FIXED_LEN] = *b"ICsd";

/// The first field of the derivation's `info`.
const DERIVE_DOMAIN: &[u8] = b"ironcrypto ic_cipher::sealer derive v1";

/// The longest AEAD key a derived sealer takes.
const MAX_KEY_LEN: usize = 32;

/// Append `field` to `buf` at `*at`, prefixed by its length as two big-endian
/// bytes, so that the fields of the result cannot be run together.
fn frame(buf: &mut [u8], at: &mut usize, field: &[u8]) {
    // Callers have checked every length against the buffer's size.
    buf[*at..*at + 2].copy_from_slice(&(field.len() as u16).to_be_bytes());
    buf[*at + 2..*at + 2 + field.len()].copy_from_slice(field);
    *at += 2 + field.len();
}

/// `HKDF-SHA-384(salt, master, info)` for the AEAD `A`, as the key bytes.
fn derive_key<A: Aead, K: Kdf>(
    master_key: &[u8],
    salt: &Salt,
    label: &[u8],
) -> Result<Zeroizing<[u8; MAX_KEY_LEN]>> {
    ensure!(
        K::NAME == "HKDF" && K::ID == "hmac-sha2-384",
        Unsupported,
        "sealer derive takes HKDF-SHA-384 only"
    );
    ensure!(
        master_key.len() >= 16,
        InvalidLength,
        "sealer derive needs a master key of at least 16 bytes"
    );
    ensure!(
        label.len() <= MAX_LABEL_LEN,
        InvalidLength,
        "sealer derive label is longer than 256 bytes"
    );
    ensure!(
        A::KEY_LEN <= MAX_KEY_LEN && A::ID.len() <= MAX_LABEL_LEN,
        Unsupported,
        "sealer derive: AEAD key too long"
    );
    let mut info = [0u8; 6 + DERIVE_DOMAIN.len() + 2 * MAX_LABEL_LEN];
    let mut at = 0;
    frame(&mut info, &mut at, DERIVE_DOMAIN);
    frame(&mut info, &mut at, A::ID.as_bytes());
    frame(&mut info, &mut at, label);
    let mut key = Zeroizing::new([0u8; MAX_KEY_LEN]);
    K::derive(master_key, salt, &info[..at], &mut key[..A::KEY_LEN])?;
    Ok(key)
}

/// Assemble `fixed || counter`, refusing the last counter value so that a
/// sealer which has used it cannot wrap.
fn nonce(fixed: &[u8; FIXED_LEN], counter: u64) -> Result<[u8; NONCE_LEN]> {
    ensure!(
        counter != u64::MAX,
        CounterExhausted,
        "sealer counter exhausted; it never reuses a nonce"
    );
    let mut n = [0u8; NONCE_LEN];
    n[..FIXED_LEN].copy_from_slice(fixed);
    n[FIXED_LEN..].copy_from_slice(&counter.to_be_bytes());
    Ok(n)
}

/// Check that `A` takes the 12-byte nonce this construction builds.
fn check_nonce_len<A: Aead>() -> Result<()> {
    ensure!(
        A::NONCE_LEN == NONCE_LEN,
        Unsupported,
        "sealer needs an AEAD with a 12-byte nonce"
    );
    Ok(())
}

/// Seals messages under nonces it builds itself, each used once.
pub struct Sealer<A: Aead> {
    aead: A,
    fixed: [u8; FIXED_LEN],
    counter: u64,
}

impl<A: Aead> Sealer<A> {
    /// A sealer whose first nonce is `fixed || 0`.
    ///
    /// `fixed` names this sender. Any other party sealing under `key` must use
    /// a different one.
    pub fn new(key: &[u8], fixed: [u8; FIXED_LEN]) -> Result<Self> {
        Self::resume(key, fixed, 0)
    }

    /// A sealer that continues from `counter`, the value a previous sealer on
    /// this key and fixed field reported from [`Sealer::counter`] when it was
    /// last used.
    ///
    /// Restoring a counter lower than one already used reuses nonces. Persist
    /// the counter before sending what it sealed, not after.
    pub fn resume(key: &[u8], fixed: [u8; FIXED_LEN], counter: u64) -> Result<Self> {
        check_nonce_len::<A>()?;
        Ok(Self {
            aead: A::new(key)?,
            fixed,
            counter,
        })
    }

    /// A sealer for a fresh session key derived from `master_key`, and the salt
    /// to keep beside what it seals.
    ///
    /// Draws [`SALT_LEN`] random bytes from `rng`, derives the key as the
    /// module documentation describes, and starts the counter at zero. Call it
    /// again whenever the store is opened for writing -- including after a
    /// restore from backup -- rather than resuming a persisted counter: a
    /// restored copy then writes under a different key from the original.
    ///
    /// `label` names the store and its format; it must be at most
    /// [`MAX_LABEL_LEN`] bytes. `K` must be `ic_kdf::Hkdf<ic_mac::HmacSha384>`.
    /// Read the matching [`Opener::derive`] with the returned salt.
    pub fn derive<K: Kdf>(
        master_key: &[u8],
        rng: &mut dyn RandomSource,
        label: &[u8],
    ) -> Result<(Self, Salt)> {
        let mut salt = [0u8; SALT_LEN];
        rng.fill(&mut salt)?;
        let key = derive_key::<A, K>(master_key, &salt, label)?;
        let sealer = Self::new(&key[..A::KEY_LEN], DERIVED_FIXED)?;
        Ok((sealer, salt))
    }

    /// The counter the next seal will use.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Encrypt `in_out` in place, write the tag, and return the nonce used.
    ///
    /// The receiver needs the nonce, or the counter, to open the message. On
    /// failure the counter does not advance.
    pub fn seal(
        &mut self,
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<[u8; NONCE_LEN]> {
        let n = nonce(&self.fixed, self.counter)?;
        self.aead.seal_detached(&n, aad, in_out, tag)?;
        self.counter += 1;
        Ok(n)
    }
}

impl<A: Aead> fmt::Debug for Sealer<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("fixed", &self.fixed)
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

/// Opens messages from one [`Sealer`], refusing replays and reordering.
pub struct Opener<A: Aead> {
    aead: A,
    fixed: [u8; FIXED_LEN],
    next: u64,
}

impl<A: Aead> Opener<A> {
    /// An opener for the sender whose fixed field is `fixed`.
    pub fn new(key: &[u8], fixed: [u8; FIXED_LEN]) -> Result<Self> {
        check_nonce_len::<A>()?;
        Ok(Self {
            aead: A::new(key)?,
            fixed,
            next: 0,
        })
    }

    /// An opener for the session key that [`Sealer::derive`] made from
    /// `master_key`, `salt` and `label`. A wrong salt, label or master key
    /// derives another key, and every open then fails authentication.
    pub fn derive<K: Kdf>(master_key: &[u8], salt: &Salt, label: &[u8]) -> Result<Self> {
        let key = derive_key::<A, K>(master_key, salt, label)?;
        Self::new(&key[..A::KEY_LEN], DERIVED_FIXED)
    }

    /// The lowest counter the next open will accept.
    pub fn next_counter(&self) -> u64 {
        self.next
    }

    /// Verify and decrypt `in_out` in place.
    ///
    /// Refuses a nonce with another sender's fixed field, or a counter lower
    /// than the last one opened plus one, before the AEAD runs. Counters may
    /// skip forward, so a lost message does not stall the stream, but never go
    /// back. On any failure the accepted counter does not advance, and
    /// `in_out` holds no unauthenticated plaintext.
    pub fn open(&mut self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<()> {
        ensure!(
            nonce.len() == NONCE_LEN,
            InvalidLength,
            "sealer nonce must be 12 bytes"
        );
        // Neither the fixed field nor the counter is secret: both travel in
        // the clear beside the ciphertext.
        ensure!(
            nonce[..FIXED_LEN] == self.fixed,
            AuthenticationFailed,
            "sealer nonce is from another sender"
        );
        let mut c = [0u8; 8];
        c.copy_from_slice(&nonce[FIXED_LEN..]);
        let counter = u64::from_be_bytes(c);
        ensure!(
            counter >= self.next && counter != u64::MAX,
            AuthenticationFailed,
            "sealer nonce replayed or out of order"
        );
        self.aead.open_detached(nonce, aad, in_out, tag)?;
        self.next = counter + 1;
        Ok(())
    }
}

impl<A: Aead> fmt::Debug for Opener<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opener")
            .field("fixed", &self.fixed)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Aes128Gcm, Aes256Gcm};
    #[cfg(not(ic_approved_only))]
    use crate::{Aes256GcmSiv, ChaCha20Poly1305};
    use ic_core::traits::Algorithm;
    use ic_core::ErrorKind;

    const KEY: [u8; 32] = [7; 32];

    fn seal_one<A: Aead>(tx: &mut Sealer<A>, msg: &[u8]) -> ([u8; NONCE_LEN], [u8; 64], [u8; 16]) {
        let mut buf = [0u8; 64];
        buf[..msg.len()].copy_from_slice(msg);
        let mut tag = [0u8; 16];
        let n = tx.seal(b"aad", &mut buf[..msg.len()], &mut tag).unwrap();
        (n, buf, tag)
    }

    /// The nonce is `fixed || counter` big-endian, and the counter advances
    /// by one per seal: SP 800-38D 8.2.1's deterministic construction.
    #[test]
    fn nonces_are_the_fixed_field_then_a_counter() {
        let mut tx = Sealer::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        for i in 0..3u64 {
            let (n, _, _) = seal_one(&mut tx, b"m");
            assert_eq!(&n[..4], b"abcd");
            assert_eq!(n[4..], i.to_be_bytes());
        }
        assert_eq!(tx.counter(), 3);
    }

    /// What a sealer produces is what the bare AEAD produces under the nonce
    /// it reports, so it adds no format of its own.
    #[test]
    fn a_seal_is_the_bare_aead_under_the_reported_nonce() {
        let mut tx = Sealer::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        seal_one(&mut tx, b"first");
        let (n, ct, tag) = seal_one(&mut tx, b"second");
        let bare = Aes256Gcm::new(&KEY).unwrap();
        let mut buf = *b"second";
        let mut t = [0u8; 16];
        bare.seal_detached(&n, b"aad", &mut buf, &mut t).unwrap();
        assert_eq!(&ct[..6], &buf);
        assert_eq!(tag, t);
    }

    #[test]
    fn every_twelve_byte_aead_round_trips() {
        fn round<A: Aead>() {
            let key = [9u8; 32];
            let key = &key[..A::KEY_LEN];
            let mut tx = Sealer::<A>::new(key, *b"wxyz").unwrap();
            let mut rx = Opener::<A>::new(key, *b"wxyz").unwrap();
            for _ in 0..3 {
                let (n, mut ct, tag) = seal_one(&mut tx, b"hello");
                rx.open(&n, b"aad", &mut ct[..5], &tag).unwrap();
                assert_eq!(&ct[..5], b"hello");
            }
        }
        round::<Aes128Gcm>();
        round::<Aes256Gcm>();
        #[cfg(not(ic_approved_only))]
        round::<ChaCha20Poly1305>();
        #[cfg(not(ic_approved_only))]
        round::<Aes256GcmSiv>();
    }

    #[test]
    fn a_replay_or_an_earlier_counter_is_refused() {
        let mut tx = Sealer::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        let mut rx = Opener::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        let (n0, ct0, t0) = seal_one(&mut tx, b"zero");
        let (n1, ct1, t1) = seal_one(&mut tx, b"one!");
        let mut buf = ct1;
        rx.open(&n1, b"aad", &mut buf[..4], &t1).unwrap();
        assert_eq!(rx.next_counter(), 2);
        // The same message again: a replay.
        let mut buf = ct1;
        let e = rx.open(&n1, b"aad", &mut buf[..4], &t1).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
        // Counter 0 arriving late: refused, though authentic.
        let mut buf = ct0;
        let e = rx.open(&n0, b"aad", &mut buf[..4], &t0).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
        assert_eq!(rx.next_counter(), 2, "a refusal does not move the window");
    }

    #[test]
    fn a_skipped_counter_is_accepted_so_a_lost_message_does_not_stall() {
        let mut tx = Sealer::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        let mut rx = Opener::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        seal_one(&mut tx, b"lost");
        let (n, mut ct, t) = seal_one(&mut tx, b"kept");
        rx.open(&n, b"aad", &mut ct[..4], &t).unwrap();
        assert_eq!(&ct[..4], b"kept");
    }

    #[test]
    fn another_senders_fixed_field_is_refused() {
        let mut tx = Sealer::<Aes256Gcm>::new(&KEY, *b"s->c").unwrap();
        let mut rx = Opener::<Aes256Gcm>::new(&KEY, *b"c->s").unwrap();
        let (n, mut ct, t) = seal_one(&mut tx, b"hi");
        assert!(rx.open(&n, b"aad", &mut ct[..2], &t).is_err());
        assert_eq!(rx.next_counter(), 0);
    }

    #[test]
    fn a_forgery_does_not_advance_the_opener() {
        let mut tx = Sealer::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        let mut rx = Opener::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        let (n, mut ct, mut t) = seal_one(&mut tx, b"hi");
        t[0] ^= 1;
        assert!(rx.open(&n, b"aad", &mut ct[..2], &t).is_err());
        assert_eq!(rx.next_counter(), 0);
    }

    /// The last counter value is never used, so a sealer cannot wrap to zero.
    #[test]
    fn an_exhausted_sealer_refuses_rather_than_wrapping() {
        let mut tx = Sealer::<Aes256Gcm>::resume(&KEY, *b"abcd", u64::MAX - 1).unwrap();
        seal_one(&mut tx, b"last");
        let mut buf = *b"over";
        let mut tag = [0u8; 16];
        let e = tx.seal(b"", &mut buf, &mut tag).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CounterExhausted);
        assert_eq!(tx.counter(), u64::MAX);
    }

    #[test]
    fn resume_continues_where_the_last_sealer_stopped() {
        let mut a = Sealer::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        seal_one(&mut a, b"0");
        seal_one(&mut a, b"1");
        let mut b = Sealer::<Aes256Gcm>::resume(&KEY, *b"abcd", a.counter()).unwrap();
        let (n, _, _) = seal_one(&mut b, b"2");
        assert_eq!(n[4..], 2u64.to_be_bytes());
    }

    #[test]
    fn debug_shows_no_key() {
        let tx = Sealer::<Aes256Gcm>::new(&KEY, *b"abcd").unwrap();
        let s = format!("{tx:?}");
        assert!(s.contains("counter") && !s.contains("aead"), "{s}");
    }

    // ---- derived session keys -------------------------------------------

    use ic_kdf::Hkdf;
    use ic_mac::{HmacSha256, HmacSha384};

    type H384 = Hkdf<HmacSha384>;

    /// A counter-mode source, so tests pick the salt and check its use.
    struct Fixed(u8);
    impl RandomSource for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.fill(self.0);
            Ok(())
        }
    }

    /// A source that never repeats within a run: each fill continues a
    /// xorshift stream, standing in for a good RNG without OS access.
    struct Stream(u64);
    impl RandomSource for Stream {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for b in out {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *b = (self.0 >> 24) as u8;
            }
            Ok(())
        }
    }

    /// RFC 5869 written out independently of `ic_kdf::Hkdf`, over HMAC-SHA-384
    /// as `ic_mac` computes it but with the extract and expand loops
    /// transcribed from section 2 of the RFC: PRK = HMAC(salt, IKM);
    /// T(i) = HMAC(PRK, T(i-1) | info | i); OKM is the first L bytes.
    /// No published HKDF-SHA-384 vector is in RFC 5869, so this compares the
    /// library with the RFC's algorithm, not with published bytes.
    fn rfc5869_sha384(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        use ic_core::traits::internal::Mac;
        let prk = HmacSha384::mac(salt, ikm).unwrap();
        let mut okm = Vec::new();
        let mut t: Vec<u8> = Vec::new();
        let mut i = 1u8;
        while okm.len() < len {
            let mut m = HmacSha384::new(prk.as_ref()).unwrap();
            m.update(&t);
            m.update(info);
            m.update(&[i]);
            t = m.finalize().as_ref().to_vec();
            okm.extend_from_slice(&t);
            i += 1;
        }
        okm.truncate(len);
        okm
    }

    fn framed(fields: &[&[u8]]) -> Vec<u8> {
        let mut v = Vec::new();
        for f in fields {
            v.extend_from_slice(&(f.len() as u16).to_be_bytes());
            v.extend_from_slice(f);
        }
        v
    }

    /// The derived key is the RFC's HKDF-SHA-384 over master, salt and the
    /// framed info; this pins every input and the framing at once.
    #[test]
    fn the_derived_key_is_rfc5869_hkdf_sha384_over_the_framed_info() {
        let salt = [0x5au8; SALT_LEN];
        let info = framed(&[DERIVE_DOMAIN, Aes256Gcm::ID.as_bytes(), b"store/v1"]);
        let want = rfc5869_sha384(&salt, &KEY, &info, 32);
        let got = derive_key::<Aes256Gcm, H384>(&KEY, &salt, b"store/v1").unwrap();
        assert_eq!(&got[..], &want[..]);
        // And the 16-byte key is its own derivation, not a prefix of that one.
        let info = framed(&[DERIVE_DOMAIN, Aes128Gcm::ID.as_bytes(), b"store/v1"]);
        let want = rfc5869_sha384(&salt, &KEY, &info, 16);
        let got = derive_key::<Aes128Gcm, H384>(&KEY, &salt, b"store/v1").unwrap();
        assert_eq!(&got[..16], &want[..]);
    }

    #[test]
    fn a_derived_pair_round_trips_for_both_aeads() {
        fn round<A: Aead>() {
            let master = [3u8; 48];
            let (mut tx, salt) =
                Sealer::<A>::derive::<H384>(&master, &mut Stream(1), b"l").unwrap();
            let mut rx = Opener::<A>::derive::<H384>(&master, &salt, b"l").unwrap();
            for _ in 0..3 {
                let (n, mut ct, tag) = seal_one(&mut tx, b"hello");
                rx.open(&n, b"aad", &mut ct[..5], &tag).unwrap();
                assert_eq!(&ct[..5], b"hello");
            }
        }
        round::<Aes256Gcm>();
        #[cfg(not(ic_approved_only))]
        round::<ChaCha20Poly1305>();
    }

    #[test]
    fn two_derives_from_one_master_differ_in_key_and_ciphertext() {
        let mut rng = Stream(7);
        let (mut a, sa) = Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut rng, b"l").unwrap();
        let (mut b, sb) = Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut rng, b"l").unwrap();
        assert_ne!(sa, sb);
        assert_ne!(
            derive_key::<Aes256Gcm, H384>(&KEY, &sa, b"l").unwrap()[..],
            derive_key::<Aes256Gcm, H384>(&KEY, &sb, b"l").unwrap()[..]
        );
        // Same plaintext, same counter, same nonce: the ciphertexts differ
        // only because the keys do.
        let (na, ca, ta) = seal_one(&mut a, b"same");
        let (nb, cb, tb) = seal_one(&mut b, b"same");
        assert_eq!(na, nb);
        assert_ne!((&ca[..4], ta), (&cb[..4], tb));
    }

    /// A restored copy: it re-derives with a salt of its own. Across many
    /// restores, every (key, nonce) pair over a run of seals is distinct.
    #[test]
    fn restores_never_repeat_a_key_and_nonce_pair() {
        use std::collections::HashSet;
        let mut rng = Stream(0x1234_5678_9abc_def1);
        let mut seen: HashSet<([u8; 32], [u8; NONCE_LEN])> = HashSet::new();
        for _restore in 0..200 {
            let (mut tx, salt) = Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut rng, b"l").unwrap();
            let key = *derive_key::<Aes256Gcm, H384>(&KEY, &salt, b"l").unwrap();
            for _ in 0..8 {
                let (n, _, _) = seal_one(&mut tx, b"m");
                assert!(seen.insert((key, n)), "a (key, nonce) pair repeated");
            }
        }
        assert_eq!(seen.len(), 1600);
    }

    /// A source stuck on one value makes every derive the same key: the test
    /// that notices a derivation which ignores its salt, or a fixed salt.
    #[test]
    fn the_salt_reaches_the_key() {
        let k = |salt: u8| *derive_key::<Aes256Gcm, H384>(&KEY, &[salt; SALT_LEN], b"l").unwrap();
        assert_ne!(k(1), k(2));
        let (_, s1) = Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut Fixed(1), b"l").unwrap();
        let (_, s2) = Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut Fixed(2), b"l").unwrap();
        assert_eq!((s1, s2), ([1; SALT_LEN], [2; SALT_LEN]));
        // Writing under salt 1 and reading under salt 2 fails.
        let (mut tx, _) = Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut Fixed(1), b"l").unwrap();
        let mut rx = Opener::<Aes256Gcm>::derive::<H384>(&KEY, &s2, b"l").unwrap();
        let (n, mut ct, t) = seal_one(&mut tx, b"hi");
        let e = rx.open(&n, b"aad", &mut ct[..2], &t).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
    }

    #[test]
    fn a_wrong_salt_label_or_master_fails_to_open() {
        let (mut tx, salt) =
            Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut Stream(9), b"lbl").unwrap();
        let mut other = salt;
        other[0] ^= 1;
        let wrong: [(&[u8; 32], &[u8], &Salt); 3] = [
            (&KEY, b"lbl", &other),
            (&KEY, b"lbm", &salt),
            (&[8u8; 32], b"lbl", &salt),
        ];
        for (master, label, salt) in wrong {
            let (n, mut ct, t) = seal_one(&mut tx, b"hi");
            let mut rx = Opener::<Aes256Gcm>::derive::<H384>(master, salt, label).unwrap();
            assert!(rx.open(&n, b"aad", &mut ct[..2], &t).is_err());
        }
        // The right three open.
        let (n, mut ct, t) = seal_one(&mut tx, b"hi");
        let mut rx = Opener::<Aes256Gcm>::derive::<H384>(&KEY, &salt, b"lbl").unwrap();
        rx.open(&n, b"aad", &mut ct[..2], &t).unwrap();
    }

    /// Labels are length-framed: moving a byte between the label and the
    /// fields around it is a different key. Unframed concatenation would make
    /// the first pair equal, so this is the rule, not a value.
    #[test]
    fn labels_are_length_framed() {
        let salt = [4u8; SALT_LEN];
        let k = |l: &[u8]| *derive_key::<Aes256Gcm, H384>(&KEY, &salt, l).unwrap();
        // "ab" + "" and "a" + "b" ... a single label cannot hold a boundary,
        // but a label that ends in the AEAD id's bytes must not match the
        // empty label with that id moved into it.
        let id = Aes256Gcm::ID.as_bytes();
        let mut spill = id.to_vec();
        spill.extend_from_slice(b"x");
        assert_ne!(k(&spill), k(b"x"));
        assert_ne!(k(b""), k(&[0, 0]));
        assert_ne!(k(b"a"), k(b"a\0"));
        // The framing is exactly two big-endian length bytes per field.
        let info = framed(&[DERIVE_DOMAIN, id, b"a"]);
        assert_eq!(info.len(), 6 + DERIVE_DOMAIN.len() + id.len() + 1);
        // A mis-framed info (no length on the label) derives another key.
        let mut bad = framed(&[DERIVE_DOMAIN, id]);
        bad.push(b'a');
        let want = rfc5869_sha384(&salt, &KEY, &bad, 32);
        assert_ne!(&k(b"a")[..], &want[..]);
    }

    #[test]
    fn derive_refuses_what_it_should() {
        let mut rng = Stream(1);
        let long = [0u8; MAX_LABEL_LEN + 1];
        assert!(Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut rng, &long).is_err());
        assert!(Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut rng, &[0; MAX_LABEL_LEN]).is_ok());
        assert!(Sealer::<Aes256Gcm>::derive::<H384>(&[1; 15], &mut rng, b"l").is_err());
        assert!(Sealer::<Aes256Gcm>::derive::<H384>(&[], &mut rng, b"l").is_err());
        // Another KDF is refused, not silently used.
        let e = Sealer::<Aes256Gcm>::derive::<Hkdf<HmacSha256>>(&KEY, &mut rng, b"l").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        // A failing RNG is an error, not a zero salt.
        struct Dead;
        impl RandomSource for Dead {
            fn fill(&mut self, _: &mut [u8]) -> Result<()> {
                Err(ic_core::Error::new(ErrorKind::EntropyFailure, "dead"))
            }
        }
        assert!(Sealer::<Aes256Gcm>::derive::<H384>(&KEY, &mut Dead, b"l").is_err());
    }
}
