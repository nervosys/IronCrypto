//! Session tickets, sealed with AES-256-GCM under keys that rotate.
//!
//! A server that issues tickets keeps no per-session state: the session's
//! secrets travel to the client inside the ticket, encrypted under a key only
//! the server holds, and come back when the client resumes. That key protects
//! every session it sealed, so this module keeps it short-lived and never lets
//! a nonce repeat under it.
//!
//! - **Keys** come from `ic_drbg::Rng::from_os()`, the SP 800-90A generator
//!   seeded from the operating system, and pass through `Zeroizing` buffers on
//!   their way into the cipher. Each key also has a random 16-byte name, sent
//!   in the clear at the front of each ticket, so a ticket for another key is
//!   turned away before the cipher runs.
//! - **Nonces** come from [`ic_cipher::Sealer`]: a fixed field then a 64-bit
//!   counter, under a key no other sealer holds, so none repeats. A key lives
//!   only as long as its sealer, which is the condition `Sealer` documents.
//! - **Rotation** is on a fixed schedule of `lifetime` seconds. The current key
//!   seals; at the end of its period it is demoted, and opens tickets for one
//!   more period, then is dropped. A ticket is therefore never accepted more
//!   than twice `lifetime` after it was issued, even when the ticketer sits
//!   idle across several periods: a key more than one period stale is dropped
//!   rather than demoted. rustls's own `TicketRotator` demotes whatever key it
//!   holds, however old.
//! - **The tag** is checked by the AEAD, and the additional data is the key
//!   name, so a name cannot be moved onto another key's ticket either.
//!
//! A ticket is `key name (16) || nonce (12) || ciphertext || tag (16)`.
//!
//! # The counter is visible
//!
//! The nonce travels in the clear, so anyone who sees two tickets from one key
//! learns how many were issued between them. verified-garbage's ticketer draws
//! random nonces for that reason. This one uses counters, as the ontology's
//! `prefer-counter-nonce` constraint for AES-GCM asks, because a counter cannot
//! collide and 96 random bits can, after enough tickets under one key. What it
//! reveals is the server's issuing rate during one key period, not anything
//! about a session.

use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::{Mutex, MutexGuard};

use ic_cipher::sealer::{FIXED_LEN, NONCE_LEN};
use ic_cipher::{Aes256Gcm, Sealer};
use ic_core::traits::Aead;
use ic_core::Zeroizing;
use rustls::server::ProducesTickets;
use rustls::Error;

const KEY_LEN: usize = 32;
const KEY_NAME_LEN: usize = 16;
const TAG_LEN: usize = 16;
const OVERHEAD: usize = KEY_NAME_LEN + NONCE_LEN + TAG_LEN;

/// How long a key seals tickets, in seconds, unless told otherwise: six hours,
/// as rustls's own providers use. Tickets are accepted for up to twice this.
pub const DEFAULT_LIFETIME: u32 = 6 * 60 * 60;

/// The longest key period accepted, in seconds: three and a half days, so that
/// twice it stays within the seven days RFC 8446 section 4.6.1 allows a ticket.
pub const MAX_LIFETIME: u32 = 302_400;

/// A [`ProducesTickets`] that seals tickets with AES-256-GCM and rotates its
/// keys. See the module documentation.
///
/// ```
/// # fn main() -> Result<(), rustls::Error> {
/// # let resolver = std::sync::Arc::new(rustls::server::ResolvesServerCertUsingSni::new());
/// let mut config = rustls::ServerConfig::builder_with_provider(ic_rustls::arc_provider())
///     .with_safe_default_protocol_versions()?
///     .with_no_client_auth()
///     .with_cert_resolver(resolver);
/// config.ticketer = ic_rustls::ticketer::Ticketer::new()?;
/// # Ok(())
/// # }
/// ```
pub struct Ticketer {
    lifetime: u32,
    clock: fn() -> u64,
    state: Mutex<State>,
}

struct State {
    current: TicketKey,
    previous: Option<TicketKey>,
    /// When `current` stops sealing, in seconds since the Unix epoch.
    rotate_at: u64,
}

impl Ticketer {
    /// A ticketer whose keys seal for [`DEFAULT_LIFETIME`].
    ///
    /// Returned as the trait object `ServerConfig::ticketer` holds, as the
    /// `Ticketer::new` of rustls's own providers is.
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Result<Arc<dyn ProducesTickets>, Error> {
        Self::with_lifetime(DEFAULT_LIFETIME)
    }

    /// A ticketer whose keys seal for `lifetime` seconds each, and open for
    /// `lifetime` more. `lifetime` must be between 1 and [`MAX_LIFETIME`].
    pub fn with_lifetime(lifetime: u32) -> Result<Arc<dyn ProducesTickets>, Error> {
        Ok(Arc::new(Self::with_clock(lifetime, unix_now)?))
    }

    fn with_clock(lifetime: u32, clock: fn() -> u64) -> Result<Self, Error> {
        if !(1..=MAX_LIFETIME).contains(&lifetime) {
            return Err(Error::General(alloc::format!(
                "a ticket key lifetime must be 1 to {MAX_LIFETIME} seconds, not {lifetime}"
            )));
        }
        let current = TicketKey::generate().ok_or(Error::FailedToGetRandomBytes)?;
        let rotate_at = clock().saturating_add(u64::from(lifetime));
        Ok(Self {
            lifetime,
            clock,
            state: Mutex::new(State {
                current,
                previous: None,
                rotate_at,
            }),
        })
    }

    /// The keys, rotated first if a period has ended. `None` if the lock is
    /// poisoned or a new key cannot be drawn; the caller then issues and
    /// accepts nothing, rather than use a key past its period.
    fn keys(&self) -> Option<MutexGuard<'_, State>> {
        let mut state = self.state.lock().ok()?;
        let now = (self.clock)();
        if now >= state.rotate_at {
            let period = u64::from(self.lifetime);
            let periods = (now - state.rotate_at) / period + 1;
            let next = TicketKey::generate()?;
            let stale = core::mem::replace(&mut state.current, next);
            // Demoted only if it sealed during the period that just ended. A
            // key whose period ended longer ago than that is dropped, so no
            // ticket outlives twice the lifetime.
            state.previous = (periods == 1).then_some(stale);
            state.rotate_at = state
                .rotate_at
                .saturating_add(periods.saturating_mul(period));
        }
        Some(state)
    }
}

impl ProducesTickets for Ticketer {
    fn enabled(&self) -> bool {
        true
    }

    /// Twice the key period: the longest any ticket is accepted.
    fn lifetime(&self) -> u32 {
        self.lifetime.saturating_mul(2)
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.keys()?.current.seal(plain)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys()?;
        keys.current
            .open(ticket)
            .or_else(|| keys.previous.as_ref()?.open(ticket))
    }
}

impl core::fmt::Debug for Ticketer {
    /// Leaves the keys out.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ticketer")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One key: its name, the sealer that owns its nonces, and the cipher that
/// opens its tickets.
struct TicketKey {
    name: [u8; KEY_NAME_LEN],
    sealer: Sealer<Aes256Gcm>,
    opener: Aes256Gcm,
    /// The longest ticket this key has sealed. Anything longer is refused
    /// before the cipher runs, which narrows what a partitioning-oracle
    /// attacker (Len, Grubbs and Ristenpart, USENIX Security 2021) can try per
    /// query.
    longest: usize,
}

impl TicketKey {
    fn generate() -> Option<Self> {
        let mut rng = ic_drbg::Rng::from_os().ok()?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill(&mut key[..]).ok()?;
        let mut name = [0u8; KEY_NAME_LEN];
        rng.fill(&mut name).ok()?;
        // The fixed field names the one sender under this key. Any value
        // serves; the name's first bytes tie a nonce to its key at a glance.
        let mut fixed = [0u8; FIXED_LEN];
        fixed.copy_from_slice(&name[..FIXED_LEN]);
        Some(Self {
            name,
            sealer: Sealer::new(&key[..], fixed).ok()?,
            opener: Aes256Gcm::new(&key[..]).ok()?,
            longest: 0,
        })
    }

    fn seal(&mut self, plain: &[u8]) -> Option<Vec<u8>> {
        let body = KEY_NAME_LEN + NONCE_LEN;
        let mut ticket = Vec::with_capacity(OVERHEAD + plain.len());
        ticket.extend_from_slice(&self.name);
        ticket.extend_from_slice(&[0u8; NONCE_LEN]);
        ticket.extend_from_slice(plain);
        let mut tag = [0u8; TAG_LEN];
        let nonce = self
            .sealer
            .seal(&self.name, &mut ticket[body..], &mut tag)
            .ok()?;
        ticket[KEY_NAME_LEN..body].copy_from_slice(&nonce);
        ticket.extend_from_slice(&tag);
        self.longest = self.longest.max(ticket.len());
        Some(ticket)
    }

    fn open(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        if ticket.len() < OVERHEAD || ticket.len() > self.longest {
            return None;
        }
        let (name, rest) = ticket.split_at(KEY_NAME_LEN);
        let (nonce, rest) = rest.split_at(NONCE_LEN);
        let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
        // Neither the name nor the nonce is secret: both travel in the clear.
        // A nonce with another fixed field was never built by this key's
        // sealer, so its ticket was never issued.
        if name != self.name || nonce[..FIXED_LEN] != self.name[..FIXED_LEN] {
            return None;
        }
        let mut plain = ciphertext.to_vec();
        self.opener
            .open_detached(nonce, name, &mut plain, tag)
            .ok()?;
        Some(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    std::thread_local! {
        /// A clock each test sets for itself. Each test runs on its own
        /// thread, so they do not share it.
        static NOW: Cell<u64> = const { Cell::new(1_000_000) };
    }

    fn now() -> u64 {
        NOW.with(Cell::get)
    }

    fn set_now(t: u64) {
        NOW.with(|n| n.set(t));
    }

    fn ticketer(lifetime: u32) -> Ticketer {
        Ticketer::with_clock(lifetime, now).unwrap()
    }

    fn name_of(ticket: &[u8]) -> &[u8] {
        &ticket[..KEY_NAME_LEN]
    }

    #[test]
    fn a_ticket_opens_to_what_was_sealed() {
        let t = ticketer(DEFAULT_LIFETIME);
        for len in [0usize, 1, 15, 16, 17, 100, 1000] {
            let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ticket = t.encrypt(&plain).unwrap();
            assert_eq!(ticket.len(), plain.len() + OVERHEAD);
            // The plaintext does not appear in the ticket.
            if len >= 16 {
                assert!(!ticket.windows(16).any(|w| w == &plain[..16]));
            }
            assert_eq!(t.decrypt(&ticket).unwrap(), plain, "{len} bytes");
        }
        assert!(t.enabled());
    }

    /// Every byte of a ticket is covered: the name by the lookup and the
    /// additional data, the nonce and the ciphertext and the tag by the AEAD.
    #[test]
    fn a_changed_ticket_is_refused() {
        let t = ticketer(DEFAULT_LIFETIME);
        let ticket = t
            .encrypt(b"resumption secrets, forty bytes long..!")
            .unwrap();
        for i in 0..ticket.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = ticket.clone();
                bad[i] ^= bit;
                assert!(t.decrypt(&bad).is_none(), "byte {i} bit {bit:#04x}");
            }
        }
        // Shortened, lengthened, and too short to hold a tag.
        assert!(t.decrypt(&ticket[..ticket.len() - 1]).is_none());
        assert!(t.decrypt(&[&ticket[..], &[0]].concat()).is_none());
        assert!(t.decrypt(&ticket[..OVERHEAD - 1]).is_none());
        assert!(t.decrypt(&[]).is_none());
        // And the original still opens: nothing above consumed it.
        assert!(t.decrypt(&ticket).is_some());
    }

    #[test]
    fn another_ticketers_ticket_is_refused() {
        let ours = ticketer(DEFAULT_LIFETIME);
        let theirs = ticketer(DEFAULT_LIFETIME);
        let ticket = theirs.encrypt(b"session").unwrap();
        ours.encrypt(&[0; 64]).unwrap();
        assert!(ours.decrypt(&ticket).is_none());

        // Even with our key's name written over theirs.
        let mine = ours.encrypt(b"session").unwrap();
        let mut forged = ticket.clone();
        forged[..KEY_NAME_LEN].copy_from_slice(name_of(&mine));
        assert!(ours.decrypt(&forged).is_none());
    }

    /// The nonce is the sealer's: the key's fixed field, then a counter that
    /// advances by one per ticket. None repeats.
    #[test]
    fn no_nonce_repeats_under_a_key() {
        let t = ticketer(DEFAULT_LIFETIME);
        let mut seen = std::collections::HashSet::new();
        for i in 0..1000u64 {
            let ticket = t.encrypt(b"x").unwrap();
            let nonce = &ticket[KEY_NAME_LEN..KEY_NAME_LEN + NONCE_LEN];
            assert_eq!(&nonce[..FIXED_LEN], &ticket[..FIXED_LEN]);
            assert_eq!(nonce[FIXED_LEN..], i.to_be_bytes());
            assert!(seen.insert(nonce.to_vec()), "nonce {i} repeated");
        }
    }

    #[test]
    fn keys_rotate_and_old_tickets_expire() {
        set_now(1_000_000);
        let t = ticketer(100);
        assert_eq!(t.lifetime(), 200);

        let a = t.encrypt(b"a").unwrap();
        set_now(1_000_099);
        let a2 = t.encrypt(b"a2").unwrap();
        assert_eq!(name_of(&a), name_of(&a2), "rotated before the period ended");

        // The period ends: a new key seals, the old one still opens.
        set_now(1_000_100);
        let b = t.encrypt(b"b").unwrap();
        assert_ne!(name_of(&a), name_of(&b));
        assert_eq!(t.decrypt(&a).unwrap(), b"a");
        assert_eq!(t.decrypt(&a2).unwrap(), b"a2");
        assert_eq!(t.decrypt(&b).unwrap(), b"b");

        // Another period: the first key is gone.
        set_now(1_000_200);
        let c = t.encrypt(b"c").unwrap();
        assert!(t.decrypt(&a).is_none(), "a ticket outlived two periods");
        assert_eq!(t.decrypt(&b).unwrap(), b"b");
        assert_eq!(t.decrypt(&c).unwrap(), b"c");

        // Idle for several periods: the key that was current is more than one
        // period stale, so it is dropped rather than demoted.
        set_now(1_000_550);
        assert!(t.decrypt(&c).is_none(), "an idle ticketer kept a stale key");
        let d = t.encrypt(b"d").unwrap();
        assert_eq!(t.decrypt(&d).unwrap(), b"d");

        // The schedule stays on its grid: the next rotation is at 1_000_600.
        set_now(1_000_599);
        assert_eq!(name_of(&t.encrypt(b"e").unwrap()), name_of(&d));
        set_now(1_000_600);
        assert_ne!(name_of(&t.encrypt(b"f").unwrap()), name_of(&d));
        assert_eq!(t.decrypt(&d).unwrap(), b"d");
    }

    /// A clock that steps back does not rotate, and does not panic.
    #[test]
    fn a_clock_that_goes_back_is_harmless() {
        set_now(1_000_000);
        let t = ticketer(100);
        let a = t.encrypt(b"a").unwrap();
        set_now(10);
        assert_eq!(t.decrypt(&a).unwrap(), b"a");
        assert_eq!(name_of(&t.encrypt(b"b").unwrap()), name_of(&a));
    }

    #[test]
    fn the_lifetime_is_bounded() {
        assert!(Ticketer::with_lifetime(0).is_err());
        assert!(Ticketer::with_lifetime(MAX_LIFETIME + 1).is_err());
        let longest = Ticketer::with_lifetime(MAX_LIFETIME).unwrap();
        // Twice the period, within RFC 8446's seven days.
        assert_eq!(longest.lifetime(), 604_800);
        assert_eq!(Ticketer::new().unwrap().lifetime(), 2 * DEFAULT_LIFETIME);
    }

    #[test]
    fn the_debug_form_leaves_out_the_keys() {
        let t = ticketer(DEFAULT_LIFETIME);
        assert_eq!(alloc::format!("{t:?}"), "Ticketer { lifetime: 21600, .. }");
    }
}
