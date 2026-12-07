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
//! ## Datagrams: a window, not a floor
//!
//! `Opener` suits a stream, where messages arrive in the order they were sent.
//! Over UDP they do not, and a receiver that refuses whatever arrives after a
//! later counter drops good datagrams. [`WindowedOpener`] keeps RFC 4303
//! section 3.4.3's anti-replay window instead, as a bitmap in RFC 6479's form
//! over the [`WINDOW`](WindowedOpener::WINDOW) counters ending at the highest
//! it has accepted (1984 by default; a const generic sets it): any counter
//! above the highest, and any within the window not yet seen, is accepted
//! once; anything older is refused. It checks the window
//! before the AEAD runs and changes it only after the AEAD has authenticated
//! the datagram, so a forgery cannot slide the window or use up a counter.
//!
//! The sender is the same [`Sealer`]. A datagram needs the counter, and it
//! need not carry the fixed field, which both sides already know: send the
//! eight bytes [`counter_of`] the nonce, and open with
//! [`WindowedOpener::open_counter`], which builds the nonce from the
//! receiver's own fixed field. That is as safe as sending the whole nonce:
//!
//! - The counter is public either way. It is authenticated because it is in
//!   the nonce: an altered counter opens under a different nonce and fails
//!   the tag, exactly as an altered ciphertext does.
//! - A datagram the other direction sealed under the same key, with the other
//!   fixed field, is opened under this side's fixed field, and fails.
//! - The window is checked from the counter as received and updated only
//!   from one that authenticated, so a counter the attacker chose gains
//!   nothing until it opens.
//!
//! ```
//! use ic_cipher::{Aes256Gcm, sealer::{counter_of, Sealer, WindowedOpener}};
//!
//! let key = [0x2a; 32]; // per session, from a key exchange and a KDF
//! let mut tx = Sealer::<Aes256Gcm>::new(&key, *b"c->s")?;
//! let mut rx = WindowedOpener::<Aes256Gcm>::new(&key, *b"c->s")?;
//!
//! let mut sent = Vec::new();
//! for msg in [*b"one", *b"two"] {
//!     let (mut buf, mut tag) = (msg, [0u8; 16]);
//!     let nonce = tx.seal(b"hdr", &mut buf, &mut tag)?;
//!     sent.push((counter_of(&nonce).to_be_bytes(), buf, tag)); // the datagram
//! }
//! // They arrive reversed: both open, once each.
//! for (counter, mut buf, tag) in sent.iter().rev().copied() {
//!     rx.open_counter(u64::from_be_bytes(counter), b"hdr", &mut buf, &tag)?;
//! }
//! let (counter, mut buf, tag) = sent[0];
//! assert!(rx.open_counter(u64::from_be_bytes(counter), b"hdr", &mut buf, &tag).is_err());
//! # Ok::<(), ic_core::Error>(())
//! ```
//!
//! ### Rekeying: one window per key, and keep the old one for a grace period
//!
//! The rule is never to reuse a *(key, nonce)* pair. A protocol that rekeys,
//! or starts a new epoch when a client roams, gives each epoch fresh keys, a
//! new `Sealer` and a new `WindowedOpener`, and both count from zero again.
//! That is correct: counter 0 under the new key is a different pair from
//! counter 0 under the old one. The window belongs to its key, so nothing
//! carries from one opener to the next, and the new one accepts counter 0.
//!
//! Datagrams sealed under the old key are still in flight when the new one
//! starts. Keep the old *opener*, not just the old key, for a grace period;
//! try the current opener first and the old one second. The old opener's
//! window is what still refuses a replay of an old-key datagram: rebuilding
//! an opener for the old key, or opening old-key datagrams with the bare AEAD,
//! would accept every one of them again. When the grace period ends, drop it.
//!
//! ```
//! use ic_cipher::{Aes256Gcm, sealer::{counter_of, Sealer, WindowedOpener}};
//!
//! struct Receiver {
//!     current: WindowedOpener<Aes256Gcm>,
//!     /// The previous epoch's opener, window and all, until its grace period
//!     /// ends. Moved here at rotation, never rebuilt.
//!     previous: Option<WindowedOpener<Aes256Gcm>>,
//! }
//!
//! impl Receiver {
//!     fn rotate(&mut self, new_key: &[u8]) -> ic_core::Result<()> {
//!         let next = WindowedOpener::new(new_key, *b"c->s")?;
//!         self.previous = Some(core::mem::replace(&mut self.current, next));
//!         Ok(())
//!     }
//!     fn end_grace(&mut self) {
//!         self.previous = None;
//!     }
//!     fn open(&mut self, counter: u64, buf: &mut [u8], tag: &[u8]) -> ic_core::Result<()> {
//!         // A failed open changes neither window, so trying both is safe.
//!         match self.current.open_counter(counter, b"hdr", buf, tag) {
//!             Ok(()) => Ok(()),
//!             Err(e) => match &mut self.previous {
//!                 Some(old) => old.open_counter(counter, b"hdr", buf, tag),
//!                 None => Err(e),
//!             },
//!         }
//!     }
//! }
//!
//! let (old_key, new_key) = ([1u8; 32], [2u8; 32]); // from the key schedule
//! let mut old_tx = Sealer::<Aes256Gcm>::new(&old_key, *b"c->s")?;
//! let mut rx = Receiver { current: WindowedOpener::new(&old_key, *b"c->s")?, previous: None };
//!
//! let (mut late, mut late_tag) = (*b"late", [0u8; 16]);
//! let late_ctr = counter_of(&old_tx.seal(b"hdr", &mut late, &mut late_tag)?);
//!
//! rx.rotate(&new_key)?;
//! let mut new_tx = Sealer::<Aes256Gcm>::new(&new_key, *b"c->s")?; // counter 0 again
//! let (mut m, mut t) = (*b"new!", [0u8; 16]);
//! let c = counter_of(&new_tx.seal(b"hdr", &mut m, &mut t)?);
//! rx.open(c, &mut m, &t)?;
//!
//! // The old-key datagram arrives late: it opens once, through the old window.
//! let (mut buf, tag) = (late, late_tag);
//! rx.open(late_ctr, &mut buf, &tag)?;
//! assert_eq!(&buf, b"late");
//! let (mut buf, tag) = (late, late_tag);
//! assert!(rx.open(late_ctr, &mut buf, &tag).is_err());
//! rx.end_grace();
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

/// The counter in a nonce a [`Sealer`] returned: its last eight bytes,
/// big-endian. It is what a datagram carries for
/// [`WindowedOpener::open_counter`].
pub fn counter_of(nonce: &[u8; NONCE_LEN]) -> u64 {
    let mut c = [0u8; 8];
    c.copy_from_slice(&nonce[FIXED_LEN..]);
    u64::from_be_bytes(c)
}

/// The default number of 64-bit words in a [`WindowedOpener`]'s bitmap: 32,
/// which is 2048 bits, RFC 6479's ring of blocks at the size WireGuard uses,
/// and a window of 1984 counters.
///
/// RFC 4303 section 3.4.3 asks for a window of at least 32 and a default of
/// 64, sized for packets reordered by one network path. A VPN or roaming shell
/// sending from several cores or over several paths reorders by more than
/// that, and a window wider than the reordering costs nothing in security: a
/// counter is still accepted once. So the default is WireGuard's, at 256 bytes
/// of state per receiver and one load and test per datagram. A protocol that
/// fixes its own window picks the words: `WindowedOpener<A, 3>` has a window
/// of 128 counters.
pub const DEFAULT_WINDOW_WORDS: usize = 32;

/// Opens datagrams from one [`Sealer`], accepting each counter at most once and
/// in any order within a sliding window.
///
/// [`Opener`] refuses anything at or below the last counter it opened, which
/// is right for a stream and wrong for UDP: a datagram overtaken by a later
/// one would be refused. This keeps RFC 4303 section 3.4.3's anti-replay
/// window, with RFC 6479's bitmap, over the [`WINDOW`](Self::WINDOW) counters
/// ending at the highest it has accepted. A counter above the highest is
/// fresh, one within the window is accepted once, and one below the window is
/// refused.
///
/// `WORDS` is the bitmap's size in 64-bit words, at least 2. RFC 6479 section
/// 2 keeps the bitmap as a ring of blocks and gives one block up so the window
/// slides by clearing whole blocks rather than shifting bits, so the window is
/// `(WORDS - 1) * 64` counters: 1984 by [default](DEFAULT_WINDOW_WORDS), 128
/// for `WORDS = 3`.
///
/// The order is RFC 4303's: the window is checked from the counter, which is
/// public, before the AEAD runs; the window moves and the counter is marked
/// seen only after the AEAD has authenticated the datagram. A forgery, even
/// one naming a counter far ahead, neither slides the window nor uses up its
/// counter, and the genuine datagram with that counter still opens.
///
/// The nonce is [`Sealer`]'s, `fixed || counter`. A datagram can carry the
/// whole nonce, for [`WindowedOpener::open`], or the eight counter bytes alone,
/// for [`WindowedOpener::open_counter`], which builds the nonce from this
/// receiver's own fixed field; the module documentation explains why the
/// second is as safe.
///
/// The window belongs to the key. One `WindowedOpener` serves one key, and a
/// rekey starts a new one at counter zero beside a new `Sealer`; see the
/// module documentation for keeping the previous key's opener for a grace
/// period.
pub struct WindowedOpener<A: Aead, const WORDS: usize = DEFAULT_WINDOW_WORDS> {
    aead: A,
    fixed: [u8; FIXED_LEN],
    /// One more than the highest counter accepted; zero before the first.
    next: u64,
    /// Bit `c % 64` of word `(c / 64) % WORDS` is set once counter `c` has
    /// been accepted. The words hold the block of the highest counter and the
    /// `WORDS - 1` before it; a block is cleared as the window slides onto it.
    seen: [u64; WORDS],
}

impl<A: Aead, const WORDS: usize> WindowedOpener<A, WORDS> {
    /// How many counters the window spans, ending at the highest accepted:
    /// `highest - (WINDOW - 1) ..= highest`.
    pub const WINDOW: u64 = (WORDS as u64).saturating_sub(1) * 64;

    /// A windowed opener for the sender whose fixed field is `fixed`.
    ///
    /// Refuses a `WORDS` below 2, which would leave no window.
    pub fn new(key: &[u8], fixed: [u8; FIXED_LEN]) -> Result<Self> {
        check_nonce_len::<A>()?;
        ensure!(
            WORDS >= 2,
            Unsupported,
            "windowed opener needs a bitmap of at least two words"
        );
        Ok(Self {
            aead: A::new(key)?,
            fixed,
            next: 0,
            seen: [0; WORDS],
        })
    }

    /// The bitmap word and bit for `counter`.
    fn slot(counter: u64) -> (usize, u64) {
        let word = ((counter >> 6) % WORDS as u64) as usize;
        (word, 1u64 << (counter & 63))
    }

    /// A windowed opener for the session key that [`Sealer::derive`] made from
    /// `master_key`, `salt` and `label`, as [`Opener::derive`].
    pub fn derive<K: Kdf>(master_key: &[u8], salt: &Salt, label: &[u8]) -> Result<Self> {
        let key = derive_key::<A, K>(master_key, salt, label)?;
        Self::new(&key[..A::KEY_LEN], DERIVED_FIXED)
    }

    /// The highest counter accepted so far, or `None` before the first.
    pub fn highest(&self) -> Option<u64> {
        self.next.checked_sub(1)
    }

    /// Whether [`WindowedOpener::open_counter`] with `counter` would pass the
    /// window check: the counter is not the last value, which no sealer uses,
    /// is not below the window, and has not been accepted already.
    ///
    /// `true` does not mean a datagram with this counter is authentic. Nothing
    /// is authenticated here: the answer reads only the window and a public
    /// value, so it is a diagnostic, telling a replay or a stale counter from
    /// a datagram that failed authentication, and a pre-filter, dropping such
    /// a datagram before the AEAD runs. Only `open` or `open_counter` decides
    /// whether a datagram is genuine. Nothing changes: the window moves only
    /// when one of them accepts a datagram.
    ///
    /// The open functions run this same check, and report its refusals as
    /// [`AuthenticationFailed`](ic_core::ErrorKind::AuthenticationFailed) like
    /// any other, so their errors do not say which check failed.
    #[must_use]
    pub fn would_accept(&self, counter: u64) -> bool {
        self.check(counter).is_ok()
    }

    /// Verify and decrypt `in_out` in place, under the nonce a [`Sealer`]
    /// returned.
    ///
    /// Refuses a nonce with another sender's fixed field, a counter already
    /// accepted, one below the window, and the last counter value, which no
    /// sealer uses, all before the AEAD runs. On any failure nothing about the
    /// window changes, and `in_out` holds no unauthenticated plaintext.
    pub fn open(&mut self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<()> {
        ensure!(
            nonce.len() == NONCE_LEN,
            InvalidLength,
            "sealer nonce must be 12 bytes"
        );
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(nonce);
        // Neither the fixed field nor the counter is secret.
        ensure!(
            n[..FIXED_LEN] == self.fixed,
            AuthenticationFailed,
            "sealer nonce is from another sender"
        );
        self.open_at(&n, aad, in_out, tag)
    }

    /// Verify and decrypt `in_out` in place, given only the counter: the
    /// datagram form, where the wire carries [`counter_of`] the sealer's nonce
    /// and not its fixed field.
    ///
    /// The nonce is rebuilt as this receiver's fixed field followed by
    /// `counter`. The counter needs no protection of its own: it is part of
    /// the nonce the AEAD authenticates under, so a changed counter fails
    /// authentication like a changed tag. The same checks as
    /// [`WindowedOpener::open`] run before the AEAD.
    pub fn open_counter(
        &mut self,
        counter: u64,
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8],
    ) -> Result<()> {
        let mut n = [0u8; NONCE_LEN];
        n[..FIXED_LEN].copy_from_slice(&self.fixed);
        n[FIXED_LEN..].copy_from_slice(&counter.to_be_bytes());
        self.open_at(&n, aad, in_out, tag)
    }

    /// Check the window, authenticate, and only then mark the counter seen.
    fn open_at(
        &mut self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8],
    ) -> Result<()> {
        let counter = counter_of(nonce);
        self.check(counter)?;
        self.aead.open_detached(nonce, aad, in_out, tag)?;
        self.accept(counter);
        Ok(())
    }

    /// Whether `counter` may be opened: RFC 4303 section 3.4.3's check, which
    /// reads the window and changes nothing. The counter is public, so
    /// branching on it leaks nothing. The one check behind both
    /// [`WindowedOpener::would_accept`] and the open functions, so the two
    /// cannot disagree.
    fn check(&self, counter: u64) -> Result<()> {
        // A sealer refuses to use the last value, so it cannot be genuine,
        // and refusing it keeps `counter + 1` below from overflowing.
        ensure!(
            counter != u64::MAX,
            AuthenticationFailed,
            "sealer counter is past the last one a sealer uses"
        );
        if counter >= self.next {
            return Ok(());
        }
        ensure!(
            self.next - counter <= Self::WINDOW,
            AuthenticationFailed,
            "sealer counter is older than the replay window"
        );
        let (word, bit) = Self::slot(counter);
        ensure!(
            self.seen[word] & bit == 0,
            AuthenticationFailed,
            "sealer counter replayed"
        );
        Ok(())
    }

    /// Record an authenticated `counter`, sliding the window if it is the new
    /// highest. Called only after [`WindowedOpener::check`] passed.
    fn accept(&mut self, counter: u64) {
        if counter >= self.next {
            // Before the first counter the bitmap is all zero, and there is no
            // highest block to slide from.
            if let Some(highest) = self.highest() {
                // Clear the blocks after the highest one, up to and including
                // the new counter's: RFC 6479's slide. Past a whole ring's
                // worth every block is cleared, once.
                let from = highest >> 6;
                let blocks = core::cmp::min((counter >> 6) - from, WORDS as u64);
                for i in 1..=blocks {
                    self.seen[((from + i) % WORDS as u64) as usize] = 0;
                }
            }
            self.next = counter + 1;
        }
        let (word, bit) = Self::slot(counter);
        self.seen[word] |= bit;
    }
}

impl<A: Aead, const WORDS: usize> fmt::Debug for WindowedOpener<A, WORDS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowedOpener")
            .field("fixed", &self.fixed)
            .field("highest", &self.highest())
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

    // ---- the windowed opener --------------------------------------------
    //
    // No published vectors exist for an anti-replay window: RFC 4303 and RFC
    // 6479 give the rule, not test data. These tests check the rule directly,
    // and `the_window_agrees_with_a_model` compares it, over random traffic,
    // with a reference that is only a set of accepted counters and their
    // maximum.

    mod windowed {
        use super::*;
        use crate::{Aes128Ccm, Aes192Ccm, Aes192Gcm, Aes256Ccm};
        #[cfg(not(ic_approved_only))]
        use crate::{Aes128GcmSiv, Aes128Ocb3, Aes192Ocb3, Aes256Ocb3, XChaCha20Poly1305};
        use std::collections::HashSet;

        const FIX: [u8; FIXED_LEN] = *b"c->s";

        /// A datagram sealed under `fixed || counter` with the bare AEAD, so a
        /// test can name any counter, the last value included, without going
        /// through a `Sealer`. The plaintext is the counter's bytes.
        struct Dgram {
            nonce: [u8; NONCE_LEN],
            ct: [u8; 8],
            tag: [u8; 16],
        }

        fn seal_at<A: Aead>(key: &[u8], fixed: [u8; FIXED_LEN], counter: u64) -> Dgram {
            let mut nonce = [0u8; NONCE_LEN];
            nonce[..FIXED_LEN].copy_from_slice(&fixed);
            nonce[FIXED_LEN..].copy_from_slice(&counter.to_be_bytes());
            let mut ct = counter.to_be_bytes();
            let mut tag = [0u8; 16];
            A::new(key)
                .unwrap()
                .seal_detached(&nonce, b"aad", &mut ct, &mut tag[..A::TAG_LEN])
                .unwrap();
            Dgram { nonce, ct, tag }
        }

        /// Open `d` through `open`, checking the plaintext when it opens.
        fn open<A: Aead, const W: usize>(rx: &mut WindowedOpener<A, W>, d: &Dgram) -> Result<()> {
            let mut buf = d.ct;
            rx.open(&d.nonce, b"aad", &mut buf, &d.tag[..A::TAG_LEN])?;
            assert_eq!(buf, d.nonce[FIXED_LEN..], "opened to the wrong plaintext");
            Ok(())
        }

        /// The same through `open_counter`, the datagram form.
        fn open_ctr<A: Aead, const W: usize>(
            rx: &mut WindowedOpener<A, W>,
            d: &Dgram,
        ) -> Result<()> {
            let mut buf = d.ct;
            let c = counter_of(&d.nonce);
            rx.open_counter(c, b"aad", &mut buf, &d.tag[..A::TAG_LEN])?;
            assert_eq!(buf, c.to_be_bytes(), "opened to the wrong plaintext");
            Ok(())
        }

        fn kind(r: Result<()>) -> ErrorKind {
            r.unwrap_err().kind()
        }

        #[test]
        fn the_window_size_is_the_ring_less_one_block() {
            assert_eq!(WindowedOpener::<Aes256Gcm>::WINDOW, 1984);
            assert_eq!(WindowedOpener::<Aes256Gcm, 3>::WINDOW, 128);
            assert_eq!(WindowedOpener::<Aes256Gcm, 2>::WINDOW, 64);
            // A bitmap of one word has no window, and is refused.
            let e = WindowedOpener::<Aes256Gcm, 1>::new(&KEY, FIX).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Unsupported);
            let e = WindowedOpener::<Aes256Gcm, 0>::new(&KEY, FIX).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Unsupported);
        }

        #[test]
        fn in_order_and_out_of_order_each_open_once() {
            let mut rx = WindowedOpener::<Aes256Gcm>::new(&KEY, FIX).unwrap();
            assert_eq!(rx.highest(), None);
            let order = [3u64, 0, 1, 7, 2, 9, 8, 4, 6, 5, 10, 11];
            for &c in &order {
                open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, c)).unwrap();
            }
            assert_eq!(rx.highest(), Some(11));
            for &c in &order {
                let d = seal_at::<Aes256Gcm>(&KEY, FIX, c);
                assert_eq!(kind(open(&mut rx, &d)), ErrorKind::AuthenticationFailed);
                assert_eq!(kind(open_ctr(&mut rx, &d)), ErrorKind::AuthenticationFailed);
            }
            assert_eq!(rx.highest(), Some(11));
        }

        /// The left edge is `highest - (WINDOW - 1)`, and the counter one
        /// below it is refused though it is authentic, so the refusal is the
        /// window's. The right edge: the highest itself is a duplicate, and
        /// the one above it is fresh.
        fn edges<const W: usize>(high: u64) {
            let w = WindowedOpener::<Aes256Gcm, W>::WINDOW;
            let mut rx = WindowedOpener::<Aes256Gcm, W>::new(&KEY, FIX).unwrap();
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, high)).unwrap();
            let below = seal_at::<Aes256Gcm>(&KEY, FIX, high - w);
            assert_eq!(kind(open(&mut rx, &below)), ErrorKind::AuthenticationFailed);
            assert_eq!(
                kind(open_ctr(&mut rx, &below)),
                ErrorKind::AuthenticationFailed
            );
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, high - (w - 1))).unwrap();
            let top = seal_at::<Aes256Gcm>(&KEY, FIX, high);
            assert_eq!(kind(open(&mut rx, &top)), ErrorKind::AuthenticationFailed);
            open_ctr(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, high + 1)).unwrap();
            assert_eq!(rx.highest(), Some(high + 1));
            // The window moved up by one with it.
            let old_edge = seal_at::<Aes256Gcm>(&KEY, FIX, high + 1 - w);
            assert_eq!(
                kind(open(&mut rx, &old_edge)),
                ErrorKind::AuthenticationFailed
            );
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, high + 2 - w)).unwrap();
        }

        #[test]
        fn both_edges_of_the_window() {
            // The highest at each position in its block, so the left edge
            // falls at each position too.
            for high in [5000u64, 5000 + 63, 64 * 100, 64 * 100 + 1, 64 * 100 - 1] {
                edges::<DEFAULT_WINDOW_WORDS>(high);
                edges::<3>(high);
                edges::<2>(high);
            }
        }

        #[test]
        fn a_forged_datagram_neither_uses_its_counter_nor_slides_the_window() {
            let mut rx = WindowedOpener::<Aes256Gcm>::new(&KEY, FIX).unwrap();
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, 0)).unwrap();
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, 2)).unwrap();
            // A forgery with a fresh counter in the window, and one far ahead.
            for c in [1u64, 5, 1_000_000] {
                let mut d = seal_at::<Aes256Gcm>(&KEY, FIX, c);
                d.tag[0] ^= 1;
                assert_eq!(kind(open(&mut rx, &d)), ErrorKind::AuthenticationFailed);
                assert_eq!(kind(open_ctr(&mut rx, &d)), ErrorKind::AuthenticationFailed);
                assert_eq!(rx.highest(), Some(2), "a forgery moved the window");
            }
            // The genuine datagrams with those counters still open: 1 would be
            // below the window had the far forgery slid it.
            for c in [1u64, 5, 1_000_000] {
                open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, c)).unwrap();
            }
            assert_eq!(rx.highest(), Some(1_000_000));
        }

        /// Altering only the counter of an authentic datagram is a forgery:
        /// the counter is in the nonce the tag covers.
        #[test]
        fn an_altered_counter_does_not_open() {
            let mut rx = WindowedOpener::<Aes256Gcm>::new(&KEY, FIX).unwrap();
            let d = seal_at::<Aes256Gcm>(&KEY, FIX, 7);
            let mut buf = d.ct;
            assert!(rx.open_counter(8, b"aad", &mut buf, &d.tag).is_err());
            assert_eq!(rx.highest(), None);
            open_ctr(&mut rx, &d).unwrap();
        }

        #[test]
        fn another_senders_datagram_is_refused_both_ways() {
            let mut rx = WindowedOpener::<Aes256Gcm>::new(&KEY, *b"c->s").unwrap();
            let d = seal_at::<Aes256Gcm>(&KEY, *b"s->c", 0);
            // The whole nonce names the other sender.
            assert_eq!(kind(open(&mut rx, &d)), ErrorKind::AuthenticationFailed);
            // The counter alone opens under this side's fixed field, and fails.
            assert_eq!(kind(open_ctr(&mut rx, &d)), ErrorKind::AuthenticationFailed);
            assert_eq!(rx.highest(), None);
            let mut buf = d.ct;
            let e = rx
                .open(&d.nonce[..11], b"aad", &mut buf, &d.tag)
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidLength);
        }

        /// A jump of many rings clears every block, so a counter whose bit
        /// was set long ago, in the same word and position, opens.
        #[test]
        fn a_large_jump_slides_the_whole_window() {
            let mut rx = WindowedOpener::<Aes256Gcm>::new(&KEY, FIX).unwrap();
            for c in 0..70u64 {
                open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, c)).unwrap();
            }
            let ring = 64 * DEFAULT_WINDOW_WORDS as u64;
            let far = ring * 1000 + 100;
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, far)).unwrap();
            // Same word and bit as counters 1 and 65, both accepted before.
            for c in [ring * 1000 + 1, ring * 1000 + 65] {
                open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, c)).unwrap();
            }
            // The old counters are now below the window.
            let d = seal_at::<Aes256Gcm>(&KEY, FIX, 69);
            assert_eq!(kind(open(&mut rx, &d)), ErrorKind::AuthenticationFailed);
            // A slide of one block, from the last counter of a block, clears
            // the block entered: its slot still holds counter 65, from a
            // ring before. Only a counter below the highest reads the bitmap,
            // so the stale bit is probed after the highest has passed it.
            let mut rx = WindowedOpener::<Aes256Gcm>::new(&KEY, FIX).unwrap();
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, 65)).unwrap();
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, ring + 63)).unwrap();
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, ring + 70)).unwrap();
            open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, ring + 65)).unwrap();
        }

        /// The sealer refuses its last counter, and the opener refuses it
        /// even when it is authentic, before the AEAD: no counter wraps.
        #[test]
        fn exhaustion_refuses_at_the_limit() {
            let mut tx = Sealer::<Aes256Gcm>::resume(&KEY, FIX, u64::MAX - 2).unwrap();
            let (n1, c1, t1) = seal_one(&mut tx, b"a");
            let (n2, c2, t2) = seal_one(&mut tx, b"b");
            let e = tx.seal(b"aad", &mut [0u8; 1], &mut [0u8; 16]).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::CounterExhausted);
            let mut rx = WindowedOpener::<Aes256Gcm>::new(&KEY, FIX).unwrap();
            let mut b = c2;
            rx.open(&n2, b"aad", &mut b[..1], &t2).unwrap();
            let mut b = c1;
            rx.open(&n1, b"aad", &mut b[..1], &t1).unwrap();
            assert_eq!(rx.highest(), Some(u64::MAX - 1));
            let last = seal_at::<Aes256Gcm>(&KEY, FIX, u64::MAX);
            assert_eq!(kind(open(&mut rx, &last)), ErrorKind::AuthenticationFailed);
            assert_eq!(
                kind(open_ctr(&mut rx, &last)),
                ErrorKind::AuthenticationFailed
            );
            // On a fresh opener too, where it would be above the highest.
            let mut rx = WindowedOpener::<Aes256Gcm>::new(&KEY, FIX).unwrap();
            assert_eq!(kind(open(&mut rx, &last)), ErrorKind::AuthenticationFailed);
            assert_eq!(rx.highest(), None);
        }

        /// A `Sealer` pairs with a `WindowedOpener` under every AEAD a sealer
        /// takes, by whole nonce and by counter alone, in reverse order.
        #[test]
        fn pairs_with_a_sealer_under_every_aead_it_takes() {
            fn round<A: Aead>() {
                let key = [9u8; 32];
                let key = &key[..A::KEY_LEN];
                let mut tx = Sealer::<A>::new(key, FIX).unwrap();
                let mut rx = WindowedOpener::<A>::new(key, FIX).unwrap();
                let sent: Vec<_> = (0..6).map(|_| seal_one(&mut tx, b"hello")).collect();
                for (i, (n, ct, tag)) in sent.iter().enumerate().rev() {
                    let mut buf = *ct;
                    let tag = &tag[..A::TAG_LEN];
                    if i % 2 == 0 {
                        rx.open(n, b"aad", &mut buf[..5], tag).unwrap();
                    } else {
                        rx.open_counter(counter_of(n), b"aad", &mut buf[..5], tag)
                            .unwrap();
                    }
                    assert_eq!(&buf[..5], b"hello", "{}", A::ID);
                    let mut again = *ct;
                    assert!(rx.open(n, b"aad", &mut again[..5], tag).is_err());
                }
                assert_eq!(rx.highest(), Some(5));
            }
            round::<Aes128Gcm>();
            round::<Aes192Gcm>();
            round::<Aes256Gcm>();
            round::<Aes128Ccm>();
            round::<Aes192Ccm>();
            round::<Aes256Ccm>();
            #[cfg(not(ic_approved_only))]
            {
                round::<ChaCha20Poly1305>();
                round::<Aes128GcmSiv>();
                round::<Aes256GcmSiv>();
                round::<Aes128Ocb3>();
                round::<Aes192Ocb3>();
                round::<Aes256Ocb3>();
                // What a sealer refuses, the opener refuses too.
                let e = WindowedOpener::<XChaCha20Poly1305>::new(&KEY, FIX).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Unsupported);
            }
        }

        #[test]
        fn a_derived_pair_round_trips() {
            let master = [3u8; 48];
            let (mut tx, salt) =
                Sealer::<Aes256Gcm>::derive::<H384>(&master, &mut Stream(1), b"l").unwrap();
            let mut rx = WindowedOpener::<Aes256Gcm>::derive::<H384>(&master, &salt, b"l").unwrap();
            let a = seal_one(&mut tx, b"hi");
            let b = seal_one(&mut tx, b"hi");
            for (n, ct, t) in [b, a] {
                let mut buf = ct;
                rx.open(&n, b"aad", &mut buf[..2], &t).unwrap();
                assert_eq!(&buf[..2], b"hi");
            }
        }

        /// TUNDRA's epochs: a new key starts a new opener whose window is
        /// empty, so counter 0 opens again; the retired opener, kept for the
        /// grace period, still opens a fresh old-key datagram once and still
        /// refuses a replay of one it has opened.
        #[test]
        fn each_key_has_its_own_window_and_a_retired_one_keeps_checking() {
            let (old_key, new_key) = ([1u8; 32], [2u8; 32]);
            let mut old_rx = WindowedOpener::<Aes256Gcm, 3>::new(&old_key, FIX).unwrap();
            for c in 0..=1000u64 {
                open(&mut old_rx, &seal_at::<Aes256Gcm>(&old_key, FIX, c)).unwrap();
            }
            let in_flight = seal_at::<Aes256Gcm>(&old_key, FIX, 1002);
            let replay = seal_at::<Aes256Gcm>(&old_key, FIX, 999);

            // Rotation: a new opener on the new key. Nothing carries over.
            let mut new_rx = WindowedOpener::<Aes256Gcm, 3>::new(&new_key, FIX).unwrap();
            assert_eq!(new_rx.highest(), None);
            for c in 0..3u64 {
                open(&mut new_rx, &seal_at::<Aes256Gcm>(&new_key, FIX, c)).unwrap();
            }
            open_ctr(&mut new_rx, &seal_at::<Aes256Gcm>(&new_key, FIX, 1000)).unwrap();
            // An old-key datagram does not open under the new key.
            assert!(open(&mut new_rx, &in_flight).is_err());
            assert_eq!(new_rx.highest(), Some(1000));

            // The retired opener: a replay is refused, not merely decrypted,
            // and the in-flight datagram opens once.
            assert_eq!(
                kind(open(&mut old_rx, &replay)),
                ErrorKind::AuthenticationFailed
            );
            assert_eq!(
                kind(open_ctr(&mut old_rx, &replay)),
                ErrorKind::AuthenticationFailed
            );
            open_ctr(&mut old_rx, &in_flight).unwrap();
            assert_eq!(
                kind(open(&mut old_rx, &in_flight)),
                ErrorKind::AuthenticationFailed
            );
            // A new-key datagram does not open under the old key.
            let fresh_new = seal_at::<Aes256Gcm>(&new_key, FIX, 1001);
            assert!(open(&mut old_rx, &fresh_new).is_err());
            open(&mut new_rx, &fresh_new).unwrap();
        }

        /// `would_accept` refuses what the window refuses, accepts what it
        /// accepts, and changes nothing, however often it is asked.
        #[test]
        fn would_accept_reads_the_window_and_changes_nothing() {
            let w = WindowedOpener::<Aes256Gcm, 3>::WINDOW;
            let mut rx = WindowedOpener::<Aes256Gcm, 3>::new(&KEY, FIX).unwrap();
            // Before the first datagram, every counter but the last is fresh.
            for c in [0u64, 1, 1000, u64::MAX - 1] {
                assert!(rx.would_accept(c), "{c}");
            }
            assert!(!rx.would_accept(u64::MAX));
            let high = 1000u64;
            for c in [high - 5, high - 3, high] {
                open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, c)).unwrap();
            }
            let before = (rx.next, rx.seen);
            for _ in 0..3 {
                // Seen.
                for c in [high - 5, high - 3, high] {
                    assert!(!rx.would_accept(c), "seen {c}");
                }
                // Too old: below the left edge, though never seen.
                for c in [high - w, high - w - 1, 0] {
                    assert!(!rx.would_accept(c), "old {c}");
                }
                // The last value, which no sealer uses.
                assert!(!rx.would_accept(u64::MAX));
                // Fresh: unseen in the window, at its left edge, and ahead.
                for c in [high - 4, high - 1, high - (w - 1), high + 1, high + 10 * w] {
                    assert!(rx.would_accept(c), "fresh {c}");
                }
            }
            assert_eq!((rx.next, rx.seen), before, "would_accept changed state");
            assert_eq!(rx.highest(), Some(high));
            // Asking did not use up a counter: each fresh one still opens,
            // and once opened is no longer accepted.
            for c in [high - 4, high - (w - 1), high + 1] {
                open(&mut rx, &seal_at::<Aes256Gcm>(&KEY, FIX, c)).unwrap();
                assert!(!rx.would_accept(c), "opened {c}");
            }
            // A forgery passes the window check yet does not open: `true` is
            // not authenticity.
            let mut d = seal_at::<Aes256Gcm>(&KEY, FIX, high + 2);
            d.tag[0] ^= 1;
            assert!(rx.would_accept(high + 2));
            assert_eq!(kind(open(&mut rx, &d)), ErrorKind::AuthenticationFailed);
            assert!(rx.would_accept(high + 2));
        }

        /// The window against a reference that knows nothing of bitmaps: the
        /// set of counters accepted and their maximum. A datagram opens iff it
        /// is authentic, not the last counter value, not in the set, and
        /// above the maximum or fewer than WINDOW below it.
        fn against_model<const W: usize>(seed: u64, base: u64, steps: usize) {
            let w = WindowedOpener::<Aes256Gcm, W>::WINDOW;
            let mut rx = WindowedOpener::<Aes256Gcm, W>::new(&KEY, FIX).unwrap();
            let mut seen: HashSet<u64> = HashSet::new();
            let mut accepted: Vec<u64> = Vec::new();
            let mut max: Option<u64> = None;
            let mut rng = Stream(seed);
            let mut draw = || {
                let mut b = [0u8; 8];
                rng.fill(&mut b).unwrap();
                u64::from_le_bytes(b)
            };
            // Opened, refused as old, as a duplicate, as forged, as the last.
            let mut outcomes = [0usize; 5];
            for step in 0..steps {
                let h = max.unwrap_or(base);
                let (r, x) = (draw(), draw());
                let c = match r % 100 {
                    // Behind, across the left edge.
                    0..=29 => h.saturating_sub(x % (w + w / 2)),
                    // At the left edge, give or take two.
                    30..=39 => h.saturating_sub(w - 2 + x % 5),
                    // Just ahead.
                    40..=58 => h.saturating_add(1 + x % 70),
                    // The last counter of the highest's block, so the next
                    // slide starts from a block's end.
                    59..=64 => h | 63,
                    // A duplicate of something accepted, or the highest.
                    65..=74 => accepted
                        .get((x as usize) % accepted.len().max(1))
                        .copied()
                        .unwrap_or(h),
                    // Jumps of up to several rings.
                    75..=82 => h.saturating_add(x % (w * 40)),
                    // A huge jump.
                    83 => h.saturating_add(1 << 40),
                    // The last values.
                    84 => u64::MAX - x % 3,
                    // A forgery somewhere near.
                    _ => h.saturating_sub(w).saturating_add(x % (2 * w + 70)),
                };
                let forged = r % 100 >= 85;
                let mut d = seal_at::<Aes256Gcm>(&KEY, FIX, c);
                if forged {
                    d.tag[(x % 16) as usize] ^= 1 << (x % 8);
                }
                // What the window alone says, before the datagram is tried.
                let window_ok =
                    c != u64::MAX && !seen.contains(&c) && max.is_none_or(|m| c > m || m - c < w);
                let before = (rx.next, rx.seen);
                let would = rx.would_accept(c);
                assert_eq!((rx.next, rx.seen), before, "would_accept changed state");
                assert_eq!(
                    would, window_ok,
                    "would_accept: W={W} seed={seed} step={step} c={c} max={max:?}"
                );
                let got = if (r >> 32) & 1 == 0 {
                    open(&mut rx, &d)
                } else {
                    open_ctr(&mut rx, &d)
                }
                .is_ok();
                let want = !forged && window_ok;
                assert_eq!(got, want, "W={W} seed={seed} step={step} c={c} max={max:?}");
                // On an authentic datagram the window decides, so
                // `would_accept` foretold the outcome.
                if !forged {
                    assert_eq!(would, got, "W={W} seed={seed} step={step} c={c}");
                }
                outcomes[if got {
                    0
                } else if forged {
                    3
                } else if c == u64::MAX {
                    4
                } else if seen.contains(&c) {
                    2
                } else {
                    1
                }] += 1;
                if got {
                    seen.insert(c);
                    accepted.push(c);
                    max = Some(max.map_or(c, |m| m.max(c)));
                }
                assert_eq!(rx.highest(), max, "step {step}");
            }
            // Every outcome happened, so the agreement covered each.
            assert!(
                outcomes.iter().all(|&n| n > 0),
                "W={W} seed={seed}: {outcomes:?}"
            );
        }

        #[test]
        fn the_window_agrees_with_a_model() {
            for seed in [1u64, 0x9e37_79b9_7f4a_7c15, 0xdead_beef_cafe_f00d] {
                against_model::<DEFAULT_WINDOW_WORDS>(seed, 0, 3000);
                against_model::<3>(seed, 0, 3000);
                against_model::<2>(seed, 0, 3000);
                // Near the end of the counter space.
                against_model::<DEFAULT_WINDOW_WORDS>(seed, u64::MAX - 5000, 1500);
                against_model::<3>(seed, u64::MAX - 300, 1500);
            }
        }

        #[test]
        fn debug_shows_no_key() {
            let rx = WindowedOpener::<Aes256Gcm>::new(&KEY, FIX).unwrap();
            let s = format!("{rx:?}");
            assert!(s.contains("highest") && !s.contains("aead"), "{s}");
        }
    }
}
