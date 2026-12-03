//! The Sparse Post-Quantum Ratchet over the ML-KEM Braid: Double Ratchet
//! revision 4 (2025-11-04; public domain), section 5, with section 5.5's
//! `ClearOldEpochs`.
//!
//! Where this differs from the printed pseudocode:
//!
//! - `KDF_SCKA_CK` is defined in [`crate::kdf::kdf_scka_ck`]; section 7.2's
//!   recommendation for it is a copy of `KDF_SCKA_INIT`'s.
//! - Section 5.6's `SkipMessageKeys(state, epoch, header.n)` followed by
//!   `N += 1` derives the key for `n + 1`, because the sender increments `N`
//!   *before* deriving (section 5.5) where the Double Ratchet increments after.
//!   Here the receiver skips to `n - 1` and derives the key for `n`, which is
//!   the key the sender used.
//! - A message number at or below a chain's counter is refused (a replay or a
//!   key already used), rather than deriving a wrong key and failing later.
//! - Stored skipped keys are bounded in total ([`crate::MAX_STORED_SKIPPED`]),
//!   oldest evicted first, as well as per chain ([`crate::MAX_SKIP`]).

use crate::braid::{Braid, Msg};
use crate::kdf::{kdf_scka_ck, kdf_scka_init, kdf_scka_rk};
use crate::suite::Suite;
use crate::wire::{Key32, Reader, Writer};
use crate::{MAX_SKIP, MAX_STORED_SKIPPED};
use alloc::vec::Vec;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result};

#[derive(Clone)]
struct Chain {
    ck: Key32,
    n: u32,
}

#[derive(Clone)]
struct Epoch {
    epoch: u64,
    send: Option<Chain>,
    receive: Option<Chain>,
}

#[derive(Clone)]
struct Skipped {
    epoch: u64,
    n: u32,
    mk: Key32,
}

/// One party's Sparse Post-Quantum Ratchet.
#[derive(Clone)]
pub(crate) struct Spqr {
    suite: Suite,
    rk: Key32,
    epoch: u64,
    /// `direction == A2B`: this party initiated the session.
    a2b: bool,
    chains: Vec<Epoch>,
    skipped: Vec<Skipped>,
    braid: Braid,
}

impl Spqr {
    /// Section 5.4's `RatchetInitAliceSCKA` (`initiator`) or
    /// `RatchetInitBobSCKA`.
    pub(crate) fn init(suite: Suite, sk: &Key32, initiator: bool) -> Result<Self> {
        let braid = if initiator {
            Braid::init_alice(suite, sk)?
        } else {
            Braid::init_bob(suite, sk)?
        };
        let [rk, ck_a, ck_b] = kdf_scka_init(suite, sk)?;
        let (cks, ckr) = if initiator {
            (ck_a, ck_b)
        } else {
            (ck_b, ck_a)
        };
        Ok(Self {
            suite,
            rk,
            epoch: 0,
            a2b: initiator,
            chains: alloc::vec![Epoch {
                epoch: 0,
                send: Some(Chain { ck: cks, n: 0 }),
                receive: Some(Chain { ck: ckr, n: 0 }),
            }],
            skipped: Vec::new(),
            braid,
        })
    }

    /// Mix an SCKA output into the root and create the new epoch's chains.
    fn add_epoch(&mut self, key_epoch: u64, key: &Key32) -> Result<()> {
        ensure!(
            key_epoch == self.epoch + 1,
            Internal,
            "ic-ratchet: SCKA emitted an epoch out of order"
        );
        let [rk, ck_a, ck_b] = kdf_scka_rk(self.suite, &self.rk, key)?;
        let (cks, ckr) = if self.a2b { (ck_a, ck_b) } else { (ck_b, ck_a) };
        self.rk = rk;
        self.chains.push(Epoch {
            epoch: key_epoch,
            send: Some(Chain { ck: cks, n: 0 }),
            receive: Some(Chain { ck: ckr, n: 0 }),
        });
        self.epoch = key_epoch;
        // A hard ceiling whatever the message pattern: the oldest goes.
        while self.chains.len() > 6 {
            let gone = self.chains.remove(0).epoch;
            self.skipped.retain(|s| s.epoch != gone);
        }
        Ok(())
    }

    /// Section 5.5's `ClearOldEpochs`: keep chains and skipped keys for the
    /// two most recent epochs only.
    fn clear_old_epochs(&mut self, sending_epoch: u64) {
        let keep_from = sending_epoch.saturating_sub(1);
        self.chains.retain(|c| c.epoch >= keep_from);
        self.skipped.retain(|s| s.epoch >= keep_from);
    }

    fn chain(&mut self, epoch: u64) -> Option<&mut Epoch> {
        self.chains.iter_mut().find(|c| c.epoch == epoch)
    }

    /// Section 5.5's `SCKARatchetSendKey`: returns the SCKA message, the
    /// message number, and the message key.
    pub(crate) fn send_key(&mut self, rng: &mut dyn RandomSource) -> Result<(Msg, u32, Key32)> {
        let suite = self.suite;
        let (msg, sending_epoch, output_key) = self.braid.send(rng)?;
        if let Some((key_epoch, key)) = output_key {
            self.add_epoch(key_epoch, &key)?;
        }
        self.clear_old_epochs(sending_epoch);
        if sending_epoch >= 1 {
            if let Some(prev) = self.chain(sending_epoch - 1) {
                prev.send = None;
            }
        }
        let epoch = self.chain(sending_epoch).ok_or(ic_core::err!(
            Internal,
            "ic-ratchet: no chain for the sending epoch"
        ))?;
        let chain = epoch.send.as_mut().ok_or(ic_core::err!(
            Internal,
            "ic-ratchet: sending chain already closed"
        ))?;
        ensure!(
            chain.n < u32::MAX,
            CounterExhausted,
            "ic-ratchet: SPQR chain exhausted"
        );
        chain.n += 1;
        let (next, mk) = kdf_scka_ck(suite, &chain.ck, chain.n)?;
        // The old chain key is overwritten (and so erased) here.
        chain.ck = next;
        Ok((msg, chain.n, mk))
    }

    /// Section 5.6's `SCKARatchetReceiveKey`.
    pub(crate) fn receive_key(&mut self, msg: &Msg, n: u32) -> Result<Key32> {
        let (receiving_epoch, output_key) = self.braid.receive(msg)?;
        if let Some((key_epoch, key)) = output_key {
            self.add_epoch(key_epoch, &key)?;
        }
        // Receive-side bound: an epoch three behind is gone whoever sends.
        let floor = self.epoch.saturating_sub(2);
        self.chains.retain(|c| c.epoch >= floor);
        self.skipped.retain(|s| s.epoch >= floor);

        if let Some(i) = self
            .skipped
            .iter()
            .position(|s| s.epoch == receiving_epoch && s.n == n)
        {
            return Ok(self.skipped.remove(i).mk);
        }
        ensure!(
            n >= 1,
            MalformedEncoding,
            "ic-ratchet: SPQR message number zero"
        );
        let suite = self.suite;
        let mut new_skipped = Vec::new();
        let mk = {
            let epoch = self.chain(receiving_epoch).ok_or(ic_core::err!(
                AuthenticationFailed,
                "ic-ratchet: SPQR epoch unknown or cleared"
            ))?;
            let chain = epoch.receive.as_mut().ok_or(ic_core::err!(
                AuthenticationFailed,
                "ic-ratchet: SPQR receiving chain closed"
            ))?;
            ensure!(
                n > chain.n,
                AuthenticationFailed,
                "ic-ratchet: SPQR message key already used"
            );
            ensure!(
                (n - chain.n - 1) as usize <= MAX_SKIP,
                InvalidParameter,
                "ic-ratchet: more than MAX_SKIP messages skipped"
            );
            while chain.n + 1 < n {
                chain.n += 1;
                let (next, mk) = kdf_scka_ck(suite, &chain.ck, chain.n)?;
                chain.ck = next;
                new_skipped.push(Skipped {
                    epoch: receiving_epoch,
                    n: chain.n,
                    mk,
                });
            }
            chain.n += 1;
            let (next, mk) = kdf_scka_ck(suite, &chain.ck, chain.n)?;
            chain.ck = next;
            mk
        };
        self.skipped.extend(new_skipped);
        if self.skipped.len() > MAX_STORED_SKIPPED {
            let excess = self.skipped.len() - MAX_STORED_SKIPPED;
            self.skipped.drain(..excess);
        }
        Ok(mk)
    }

    /// The number of stored skipped keys, for tests.
    pub(crate) fn skipped_len(&self) -> usize {
        self.skipped.len()
    }

    /// The braid's epoch, for tests and status.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.raw(&self.rk[..]).u64(self.epoch).u8(self.a2b as u8);
        w.u32(self.chains.len() as u32);
        for c in &self.chains {
            w.u64(c.epoch);
            for chain in [&c.send, &c.receive] {
                match chain {
                    Some(ch) => {
                        w.u8(1).raw(&ch.ck[..]).u32(ch.n);
                    }
                    None => {
                        w.u8(0);
                    }
                }
            }
        }
        w.u32(self.skipped.len() as u32);
        for s in &self.skipped {
            w.u64(s.epoch).u32(s.n).raw(&s.mk[..]);
        }
        self.braid.encode(w);
    }

    /// The ratchet's body; its suite comes from the session around it.
    pub(crate) fn decode(r: &mut Reader<'_>, suite: Suite) -> Result<Self> {
        let rk = r.key()?;
        let epoch = r.u64()?;
        let a2b = r.bool()?;
        let n = r.count(10)?;
        ensure!(n <= 8, MalformedEncoding, "ic-ratchet: SPQR chain count");
        let mut chains = Vec::with_capacity(n);
        for _ in 0..n {
            let e = r.u64()?;
            let mut pair = [None, None];
            for slot in pair.iter_mut() {
                if r.bool()? {
                    *slot = Some(Chain {
                        ck: r.key()?,
                        n: r.u32()?,
                    });
                }
            }
            let [send, receive] = pair;
            chains.push(Epoch {
                epoch: e,
                send,
                receive,
            });
        }
        let n = r.count(44)?;
        ensure!(
            n <= MAX_STORED_SKIPPED,
            MalformedEncoding,
            "ic-ratchet: SPQR skipped count"
        );
        let mut skipped = Vec::with_capacity(n);
        for _ in 0..n {
            skipped.push(Skipped {
                epoch: r.u64()?,
                n: r.u32()?,
                mk: r.key()?,
            });
        }
        let braid = Braid::decode(r, suite)?;
        Ok(Self {
            suite,
            rk,
            epoch,
            a2b,
            chains,
            skipped,
            braid,
        })
    }
}
