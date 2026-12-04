//! The elliptic-curve Double Ratchet with header encryption: Double Ratchet
//! revision 4 (2025-11-04; public domain), sections 3 and 4.
//!
//! The ratchet produces message keys; the Triple Ratchet in
//! [`crate::session`] combines them with the SPQR's and does the encryption.
//! Where this differs from the printed pseudocode:
//!
//! - `KDF_RK_HE`'s info carries both ratchet public keys (deviation 5).
//! - A message number below the receiving chain's counter, with no stored key,
//!   is refused as a replay rather than deriving a wrong key.
//! - The ratchet keys are the suite's: P-384 (SEC1 uncompressed, 97 bytes)
//!   for the CNSA suite, X25519 for the fallback. Every peer ratchet key goes
//!   through `ic_ec`'s agreement, which validates a P-384 point in full.
//! - Stored skipped keys expire after [`crate::SKIPPED_KEY_LIFETIME`] DH ratchet
//!   steps (section 8.4's suggestion) and are bounded in total by
//!   [`crate::MAX_STORED_SKIPPED`], oldest evicted first.

use crate::identity::{dh, generate_dh};
use crate::kdf::{kdf_ck, kdf_rk_he};
use crate::suite::Suite;
use crate::wire::{Key32, Reader, SecretBytes, Writer};
use crate::{MAX_SKIP, MAX_STORED_SKIPPED, SKIPPED_KEY_LIFETIME};
use alloc::vec::Vec;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result};

/// The Double Ratchet header fields (section 3.1's `HEADER`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct EcHeader {
    pub(crate) dh: Vec<u8>,
    pub(crate) pn: u32,
    pub(crate) n: u32,
}

/// Which header key opened a header (section 4.6's `DecryptHeader`, with
/// `TrySkippedMessageKeysHE`'s keys).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HeaderKeyRole {
    /// `HKr`: the current receiving chain.
    Current,
    /// `NHKr`: a DH ratchet step.
    Next,
    /// A header key some stored skipped message key is filed under.
    Skipped,
}

#[derive(Clone)]
struct Skipped {
    hk: Key32,
    n: u32,
    mk: Key32,
    step: u32,
}

/// One party's Double Ratchet state with header encryption (section 4.3).
#[derive(Clone)]
pub(crate) struct EcRatchet {
    suite: Suite,
    initiator: bool,
    dhs_secret: SecretBytes,
    dhs_public: Vec<u8>,
    dhr: Option<Vec<u8>>,
    rk: Key32,
    cks: Option<Key32>,
    ckr: Option<Key32>,
    ns: u32,
    nr: u32,
    pn: u32,
    hks: Option<Key32>,
    hkr: Option<Key32>,
    nhks: Key32,
    nhkr: Key32,
    step: u32,
    skipped: Vec<Skipped>,
}

impl EcRatchet {
    /// `(initiator's key, responder's key)` for `KDF_RK_HE`'s info.
    fn role_order<'a>(&self, local: &'a [u8], remote: &'a [u8]) -> (&'a [u8], &'a [u8]) {
        if self.initiator {
            (local, remote)
        } else {
            (remote, local)
        }
    }

    /// Section 4.4's `RatchetInitAliceHE`.
    pub(crate) fn init_alice(
        suite: Suite,
        sk: &Key32,
        bob_public: &[u8],
        shared_hka: &Key32,
        shared_nhkb: &Key32,
        rng: &mut dyn RandomSource,
    ) -> Result<Self> {
        let (dhs_secret, dhs_public) = generate_dh(suite, rng)?;
        let dh_out = dh(suite, &dhs_secret, bob_public)?;
        let [rk, cks, nhks] = kdf_rk_he(suite, sk, &dh_out, &dhs_public, bob_public)?;
        Ok(Self {
            suite,
            initiator: true,
            dhs_secret,
            dhs_public,
            dhr: Some(bob_public.to_vec()),
            rk,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            hks: Some(shared_hka.clone()),
            hkr: None,
            nhks,
            nhkr: shared_nhkb.clone(),
            step: 0,
            skipped: Vec::new(),
        })
    }

    /// Section 4.4's `RatchetInitBobHE`.
    pub(crate) fn init_bob(
        suite: Suite,
        sk: &Key32,
        bob_secret: &SecretBytes,
        bob_public: &[u8],
        shared_hka: &Key32,
        shared_nhkb: &Key32,
    ) -> Self {
        Self {
            suite,
            initiator: false,
            dhs_secret: bob_secret.clone(),
            dhs_public: bob_public.to_vec(),
            dhr: None,
            rk: sk.clone(),
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            hks: None,
            hkr: None,
            nhks: shared_nhkb.clone(),
            nhkr: shared_hka.clone(),
            step: 0,
            skipped: Vec::new(),
        }
    }

    /// Section 3.4's `RatchetSendKey`, with section 4.5's header key: the
    /// header to send, the key to encrypt it under, and the message key.
    pub(crate) fn send_key(&mut self) -> Result<(EcHeader, Key32, Key32)> {
        let ck = self.cks.as_ref().ok_or(ic_core::err!(
            InvalidParameter,
            "ic-ratchet: no sending chain yet"
        ))?;
        let hks = self.hks.clone().ok_or(ic_core::err!(
            InvalidParameter,
            "ic-ratchet: no sending header key yet"
        ))?;
        ensure!(
            self.ns < u32::MAX,
            CounterExhausted,
            "ic-ratchet: sending chain exhausted"
        );
        let (next, mk) = kdf_ck(self.suite, ck)?;
        // The old chain key is overwritten, and so erased, here.
        self.cks = Some(next);
        let header = EcHeader {
            dh: self.dhs_public.clone(),
            pn: self.pn,
            n: self.ns,
        };
        self.ns += 1;
        Ok((header, hks, mk))
    }

    /// The header keys to try on an incoming header, each once, with its
    /// role: `HKr`, `NHKr`, then each distinct key skipped keys are filed
    /// under.
    pub(crate) fn header_keys(&self) -> Vec<(Key32, HeaderKeyRole)> {
        let mut out: Vec<(Key32, HeaderKeyRole)> = Vec::new();
        if let Some(hkr) = &self.hkr {
            out.push((hkr.clone(), HeaderKeyRole::Current));
        }
        out.push((self.nhkr.clone(), HeaderKeyRole::Next));
        for s in &self.skipped {
            if !out
                .iter()
                .any(|(k, _)| ic_core::ct::verify(&k[..], &s.hk[..]))
            {
                out.push((s.hk.clone(), HeaderKeyRole::Skipped));
            }
        }
        out
    }

    /// Section 4.6's `RatchetDecryptHE` after the header has been opened by
    /// `hk`, which played `role`: the message key for `header`.
    pub(crate) fn receive_key(
        &mut self,
        header: &EcHeader,
        hk: &Key32,
        role: HeaderKeyRole,
        rng: &mut dyn RandomSource,
    ) -> Result<Key32> {
        // TrySkippedMessageKeysHE
        if let Some(i) = self
            .skipped
            .iter()
            .position(|s| s.n == header.n && ic_core::ct::verify(&s.hk[..], &hk[..]))
        {
            return Ok(self.skipped.remove(i).mk);
        }
        match role {
            HeaderKeyRole::Next => {
                self.skip_message_keys(header.pn)?;
                self.dh_ratchet(header, rng)?;
            }
            HeaderKeyRole::Current => {}
            HeaderKeyRole::Skipped => {
                return Err(ic_core::err!(
                    AuthenticationFailed,
                    "ic-ratchet: message key already used or expired"
                ))
            }
        }
        ensure!(
            header.n >= self.nr,
            AuthenticationFailed,
            "ic-ratchet: message key already used"
        );
        self.skip_message_keys(header.n)?;
        let ck = self
            .ckr
            .as_ref()
            .ok_or(ic_core::err!(Internal, "ic-ratchet: no receiving chain"))?;
        let (next, mk) = kdf_ck(self.suite, ck)?;
        self.ckr = Some(next);
        self.nr += 1;
        Ok(mk)
    }

    /// Section 4.6's `SkipMessageKeysHE`.
    fn skip_message_keys(&mut self, until: u32) -> Result<()> {
        ensure!(
            (until as u64) <= self.nr as u64 + MAX_SKIP as u64,
            InvalidParameter,
            "ic-ratchet: more than MAX_SKIP messages skipped"
        );
        if let (Some(ckr), Some(hkr)) = (self.ckr.as_mut(), self.hkr.as_ref()) {
            while self.nr < until {
                let (next, mk) = kdf_ck(self.suite, ckr)?;
                *ckr = next;
                self.skipped.push(Skipped {
                    hk: hkr.clone(),
                    n: self.nr,
                    mk,
                    step: self.step,
                });
                self.nr += 1;
            }
        }
        if self.skipped.len() > MAX_STORED_SKIPPED {
            let excess = self.skipped.len() - MAX_STORED_SKIPPED;
            self.skipped.drain(..excess);
        }
        Ok(())
    }

    /// Section 4.6's `DHRatchetHE`.
    fn dh_ratchet(&mut self, header: &EcHeader, rng: &mut dyn RandomSource) -> Result<()> {
        let suite = self.suite;
        // Validate the peer key (P-384: SP 800-56A full validation) before
        // any state changes, so a bad key leaves the ratchet as it was.
        let dh_out = dh(suite, &self.dhs_secret, &header.dh)?;
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.hks = Some(self.nhks.clone());
        self.hkr = Some(self.nhkr.clone());
        self.dhr = Some(header.dh.clone());
        let (a, b) = self.role_order(&self.dhs_public, &header.dh);
        let [rk, ckr, nhkr] = kdf_rk_he(suite, &self.rk, &dh_out, a, b)?;
        self.rk = rk;
        self.ckr = Some(ckr);
        self.nhkr = nhkr;
        let (secret, public) = generate_dh(suite, rng)?;
        // The old ratchet private key is overwritten, and so erased, here.
        self.dhs_secret = secret;
        self.dhs_public = public;
        let dh_out = dh(suite, &self.dhs_secret, &header.dh)?;
        let (a, b) = self.role_order(&self.dhs_public, &header.dh);
        let [rk, cks, nhks] = kdf_rk_he(suite, &self.rk, &dh_out, a, b)?;
        self.rk = rk;
        self.cks = Some(cks);
        self.nhks = nhks;
        self.step = self.step.wrapping_add(1);
        let step = self.step;
        self.skipped
            .retain(|s| step.wrapping_sub(s.step) <= SKIPPED_KEY_LIFETIME);
        Ok(())
    }

    /// The number of stored skipped keys, for tests.
    pub(crate) fn skipped_len(&self) -> usize {
        self.skipped.len()
    }

    /// DH ratchet steps taken, for tests and status.
    pub(crate) fn step(&self) -> u32 {
        self.step
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u8(self.initiator as u8)
            .raw(&self.dhs_secret[..])
            .raw(&self.dhs_public)
            .opt(self.dhr.as_deref())
            .raw(&self.rk[..])
            .opt32(self.cks.as_deref())
            .opt32(self.ckr.as_deref())
            .u32(self.ns)
            .u32(self.nr)
            .u32(self.pn)
            .opt32(self.hks.as_deref())
            .opt32(self.hkr.as_deref())
            .raw(&self.nhks[..])
            .raw(&self.nhkr[..])
            .u32(self.step)
            .u32(self.skipped.len() as u32);
        for s in &self.skipped {
            w.raw(&s.hk[..]).u32(s.n).raw(&s.mk[..]).u32(s.step);
        }
    }

    /// The ratchet's body; its suite comes from the session around it.
    pub(crate) fn decode(r: &mut Reader<'_>, suite: Suite) -> Result<Self> {
        let initiator = r.bool()?;
        let dhs_secret = r.secret(suite.ec_secret_len())?;
        let dhs_public = r.vec(suite.ec_public_len())?;
        let dhr = r.opt_vec(suite.ec_public_len())?;
        let rk = r.key()?;
        let cks = r.opt_key()?;
        let ckr = r.opt_key()?;
        let ns = r.u32()?;
        let nr = r.u32()?;
        let pn = r.u32()?;
        let hks = r.opt_key()?;
        let hkr = r.opt_key()?;
        let nhks = r.key()?;
        let nhkr = r.key()?;
        let step = r.u32()?;
        let n = r.count(72)?;
        ensure!(
            n <= MAX_STORED_SKIPPED,
            MalformedEncoding,
            "ic-ratchet: skipped count"
        );
        let mut skipped = Vec::with_capacity(n);
        for _ in 0..n {
            skipped.push(Skipped {
                hk: r.key()?,
                n: r.u32()?,
                mk: r.key()?,
                step: r.u32()?,
            });
        }
        Ok(Self {
            suite,
            initiator,
            dhs_secret,
            dhs_public,
            dhr,
            rk,
            cks,
            ckr,
            ns,
            nr,
            pn,
            hks,
            hkr,
            nhks,
            nhkr,
            step,
            skipped,
        })
    }
}
