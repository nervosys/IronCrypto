//! The ML-KEM Braid: a Sparse Continuous Key Agreement over ML-KEM-1024.
//!
//! Transcribed state for state from Signal's "The ML-KEM Braid Protocol",
//! revision 1 (2025-02-21, last updated 2025-09-26; public domain), section
//! 2.5, with the authenticator of section 2.4 and initialization of section
//! 2.6. Transition numbers in comments are the specification's. Where this
//! differs, it says so:
//!
//! - `hek` is `SHA3-256(ek_vector || ek_seed)`, FIPS 203's `H(ek)` for the key
//!   in its standard order; the specification prints the halves the other way
//!   round, which would not decapsulate.
//! - `receiving_epoch` is `msg.epoch - 1`, the sender's `sending_epoch`, rather
//!   than the receiver's own `state.epoch - 1`, which differs for a message
//!   from an earlier epoch delivered late.
//! - In `Ct1Acknowledged`, an `Ek` chunk delayed past the acknowledgement is
//!   still taken, and in `EkReceivedCt1Sampled` a `Ct1Ack` counts as an
//!   acknowledgement as `EkCt1Ack` does.
//! - MACs are compared with `ic_core::ct::verify`.

use crate::erasure::{Chunk, Decoder, Encoder, CHUNK_LEN};
use crate::kdf::{braid_mac, kdf_auth, kdf_ok};
use crate::suite::Suite;
use crate::wire::{key32, Key32, Reader, SecretBytes, Writer};
use alloc::vec::Vec;
use ic_core::traits::internal::Digest;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroizing};
use ic_hash::Sha3_256;
use ic_mlkem::kem1024 as kem;
use ic_mlkem::MlKem1024;

/// `HEADER_SIZE`: `ek_seed || hek`.
pub(crate) const HEADER_SIZE: usize = 64;
/// `EK_SIZE`: the vector part of the encapsulation key.
pub(crate) const EK_SIZE: usize = kem::EK_VECTOR_LEN;
/// `CT1_SIZE`.
pub(crate) const CT1_SIZE: usize = kem::CT1_LEN;
/// `CT2_SIZE`.
pub(crate) const CT2_SIZE: usize = kem::CT2_LEN;
/// `MAC_SIZE`: the suite's HMAC output, in full: 32 bytes (HMAC-SHA-256,
/// section 2.4's recommendation) for the X25519 suite, 64 (HMAC-SHA-512) for
/// the CNSA suite.
pub(crate) const fn mac_size(suite: Suite) -> usize {
    suite.hash_len()
}

/// Section 2.3's message types.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum MsgType {
    None = 0,
    Hdr = 1,
    Ek = 2,
    EkCt1Ack = 3,
    Ct1Ack = 4,
    Ct1 = 5,
    Ct2 = 6,
}

impl MsgType {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::None,
            1 => Self::Hdr,
            2 => Self::Ek,
            3 => Self::EkCt1Ack,
            4 => Self::Ct1Ack,
            5 => Self::Ct1,
            6 => Self::Ct2,
            _ => {
                return Err(ic_core::err!(
                    MalformedEncoding,
                    "ic-ratchet: braid message type"
                ))
            }
        })
    }

    fn has_data(self) -> bool {
        !matches!(self, Self::None | Self::Ct1Ack)
    }
}

/// A Braid message: section 2.3's `epoch`, `type` and optional chunk.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Msg {
    pub(crate) epoch: u64,
    pub(crate) kind: MsgType,
    pub(crate) chunk: Option<Chunk>,
}

impl Msg {
    fn new(epoch: u64, kind: MsgType, chunk: Option<Chunk>) -> Self {
        Self { epoch, kind, chunk }
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u64(self.epoch).u8(self.kind as u8);
        if let Some(c) = &self.chunk {
            w.u16(c.index).raw(&c.data);
        }
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let epoch = r.u64()?;
        let kind = MsgType::from_u8(r.u8()?)?;
        let chunk = if kind.has_data() {
            Some(Chunk {
                index: r.u16()?,
                data: r.array::<CHUNK_LEN>()?,
            })
        } else {
            None
        };
        Ok(Self { epoch, kind, chunk })
    }

    fn data(&self) -> Result<&Chunk> {
        self.chunk.as_ref().ok_or(ic_core::err!(
            MalformedEncoding,
            "ic-ratchet: braid message without data"
        ))
    }
}

/// Section 2.4's Ratcheted Authenticator.
#[derive(Clone)]
struct Authenticator {
    suite: Suite,
    root_key: Key32,
    mac_key: Key32,
}

impl Authenticator {
    fn init(suite: Suite, epoch: u64, key: &Key32) -> Result<Self> {
        let mut a = Self {
            suite,
            root_key: key32(),
            mac_key: key32(),
        };
        a.update(epoch, key)?;
        Ok(a)
    }

    fn update(&mut self, epoch: u64, key: &Key32) -> Result<()> {
        let (root, mac) = kdf_auth(self.suite, &self.root_key, key, epoch)?;
        self.root_key = root;
        self.mac_key = mac;
        Ok(())
    }

    fn mac_hdr(&self, epoch: u64, hdr: &[u8]) -> Result<Vec<u8>> {
        braid_mac(self.suite, &self.mac_key, b":ekheader", epoch, hdr)
    }

    fn mac_ct(&self, epoch: u64, ct: &[u8]) -> Result<Vec<u8>> {
        braid_mac(self.suite, &self.mac_key, b":ciphertext", epoch, ct)
    }

    fn vfy_hdr(&self, epoch: u64, hdr: &[u8], mac: &[u8]) -> Result<()> {
        ensure!(
            ic_core::ct::verify(&self.mac_hdr(epoch, hdr)?, mac),
            AuthenticationFailed,
            "ic-ratchet: braid header MAC"
        );
        Ok(())
    }

    fn vfy_ct(&self, epoch: u64, ct: &[u8], mac: &[u8]) -> Result<()> {
        ensure!(
            ic_core::ct::verify(&self.mac_ct(epoch, ct)?, mac),
            AuthenticationFailed,
            "ic-ratchet: braid ciphertext MAC"
        );
        Ok(())
    }
}

/// Section 2.5's states and what each carries beyond `epoch` and `auth`.
#[derive(Clone)]
enum State {
    KeysUnsampled,
    KeysSampled {
        dk: SecretBytes,
        ek_vector: Vec<u8>,
        header_encoder: Encoder,
    },
    HeaderSent {
        dk: SecretBytes,
        ct1_decoder: Decoder,
        ek_encoder: Encoder,
    },
    Ct1Received {
        dk: SecretBytes,
        ct1: Vec<u8>,
        ek_encoder: Encoder,
    },
    EkSentCt1Received {
        dk: SecretBytes,
        ct1: Vec<u8>,
        ct2_decoder: Decoder,
    },
    NoHeaderReceived {
        header_decoder: Decoder,
    },
    HeaderReceived {
        ek_seed: [u8; 32],
        hek: [u8; 32],
        ek_decoder: Decoder,
    },
    Ct1Sampled {
        ek_seed: [u8; 32],
        hek: [u8; 32],
        encaps_secret: SecretBytes,
        ct1: Vec<u8>,
        ct1_encoder: Encoder,
        ek_decoder: Decoder,
    },
    EkReceivedCt1Sampled {
        encaps_secret: SecretBytes,
        ct1: Vec<u8>,
        ek_seed: [u8; 32],
        ek_vector: Vec<u8>,
        ct1_encoder: Encoder,
    },
    Ct1Acknowledged {
        ek_seed: [u8; 32],
        hek: [u8; 32],
        encaps_secret: SecretBytes,
        ct1: Vec<u8>,
        ek_decoder: Decoder,
    },
    Ct2Sampled {
        ct2_encoder: Encoder,
    },
}

/// An epoch's shared secret, as SCKA functions output it.
pub(crate) type OutputKey = Option<(u64, Key32)>;

/// One party's ML-KEM Braid state.
#[derive(Clone)]
pub(crate) struct Braid {
    suite: Suite,
    epoch: u64,
    auth: Authenticator,
    state: State,
}

/// `SHA3-256(ek_vector || ek_seed)`: FIPS 203's `H(ek)`.
fn ek_hash(ek_vector: &[u8], ek_seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ek_vector);
    h.update(ek_seed);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.finalize().as_ref());
    out
}

fn full_ek(ek_vector: &[u8], ek_seed: &[u8; 32]) -> Result<[u8; kem::ENCAPS_KEY_LEN]> {
    ensure!(
        ek_vector.len() == EK_SIZE,
        Internal,
        "ic-ratchet: ek_vector length"
    );
    let mut ek = [0u8; kem::ENCAPS_KEY_LEN];
    ek[..EK_SIZE].copy_from_slice(ek_vector);
    ek[EK_SIZE..].copy_from_slice(ek_seed);
    Ok(ek)
}

fn encaps2(
    encaps_secret: &SecretBytes,
    ek_seed: &[u8; 32],
    ek_vector: &[u8],
) -> Result<[u8; CT2_SIZE]> {
    let ek = full_ek(ek_vector, ek_seed)?;
    let mut secret = Zeroizing::new([0u8; kem::ENCAPS_SECRET_LEN]);
    ensure!(
        encaps_secret.len() == kem::ENCAPS_SECRET_LEN,
        Internal,
        "ic-ratchet: encaps secret"
    );
    secret.copy_from_slice(encaps_secret);
    let mut ct2 = [0u8; CT2_SIZE];
    MlKem1024::encapsulate2(&secret, &ek, &mut ct2)?;
    Ok(ct2)
}

impl Braid {
    /// Section 2.6's `InitAlice`.
    pub(crate) fn init_alice(suite: Suite, shared_secret: &Key32) -> Result<Self> {
        Ok(Self {
            suite,
            epoch: 1,
            auth: Authenticator::init(suite, 1, shared_secret)?,
            state: State::KeysUnsampled,
        })
    }

    /// Section 2.6's `InitBob`.
    pub(crate) fn init_bob(suite: Suite, shared_secret: &Key32) -> Result<Self> {
        Ok(Self {
            suite,
            epoch: 1,
            auth: Authenticator::init(suite, 1, shared_secret)?,
            state: State::NoHeaderReceived {
                header_decoder: Decoder::new(HEADER_SIZE + mac_size(suite)),
            },
        })
    }

    /// The epoch being negotiated.
    #[cfg(test)]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// `Send(state) -> (msg, sending_epoch, output_key)`.
    pub(crate) fn send(&mut self, rng: &mut dyn RandomSource) -> Result<(Msg, u64, OutputKey)> {
        let epoch = self.epoch;
        let sending_epoch = epoch - 1;
        let mut output_key: OutputKey = None;
        let placeholder = State::KeysUnsampled;
        let state = core::mem::replace(&mut self.state, placeholder);
        let (msg, next) = match state {
            State::KeysUnsampled => {
                let mut ek = [0u8; kem::ENCAPS_KEY_LEN];
                let mut dk = Zeroizing::new([0u8; kem::DECAPS_KEY_LEN]);
                MlKem1024::keygen(rng, &mut ek, &mut dk)?;
                let mut ek_seed = [0u8; 32];
                ek_seed.copy_from_slice(&ek[EK_SIZE..]);
                let hek = ek_hash(&ek[..EK_SIZE], &ek_seed);
                let mut header = Vec::with_capacity(HEADER_SIZE + mac_size(self.suite));
                header.extend_from_slice(&ek_seed);
                header.extend_from_slice(&hek);
                let mac = self.auth.mac_hdr(epoch, &header)?;
                header.extend_from_slice(&mac);
                let mut header_encoder = Encoder::new(&header);
                let chunk = header_encoder.next_chunk();
                // Transition (1)
                (
                    Msg::new(epoch, MsgType::Hdr, Some(chunk)),
                    State::KeysSampled {
                        dk: SecretBytes::from_slice(&dk[..]),
                        ek_vector: ek[..EK_SIZE].to_vec(),
                        header_encoder,
                    },
                )
            }
            State::KeysSampled {
                dk,
                ek_vector,
                mut header_encoder,
            } => {
                let chunk = header_encoder.next_chunk();
                (
                    Msg::new(epoch, MsgType::Hdr, Some(chunk)),
                    State::KeysSampled {
                        dk,
                        ek_vector,
                        header_encoder,
                    },
                )
            }
            State::HeaderSent {
                dk,
                ct1_decoder,
                mut ek_encoder,
            } => {
                let chunk = ek_encoder.next_chunk();
                (
                    Msg::new(epoch, MsgType::Ek, Some(chunk)),
                    State::HeaderSent {
                        dk,
                        ct1_decoder,
                        ek_encoder,
                    },
                )
            }
            State::Ct1Received {
                dk,
                ct1,
                mut ek_encoder,
            } => {
                let chunk = ek_encoder.next_chunk();
                (
                    Msg::new(epoch, MsgType::EkCt1Ack, Some(chunk)),
                    State::Ct1Received {
                        dk,
                        ct1,
                        ek_encoder,
                    },
                )
            }
            s @ State::EkSentCt1Received { .. } => (Msg::new(epoch, MsgType::None, None), s),
            s @ State::NoHeaderReceived { .. } => (Msg::new(epoch, MsgType::None, None), s),
            State::HeaderReceived {
                ek_seed,
                hek,
                ek_decoder,
            } => {
                let mut ct1 = [0u8; CT1_SIZE];
                let mut secret = Zeroizing::new([0u8; kem::ENCAPS_SECRET_LEN]);
                let mut ss = key32();
                MlKem1024::encapsulate1(rng, &ek_seed, &hek, &mut ct1, &mut secret, &mut ss)?;
                let ss = kdf_ok(self.suite, &ss, epoch)?;
                self.auth.update(epoch, &ss)?;
                let mut ct1_encoder = Encoder::new(&ct1);
                let chunk = ct1_encoder.next_chunk();
                output_key = Some((epoch, ss));
                // Transition (7)
                (
                    Msg::new(epoch, MsgType::Ct1, Some(chunk)),
                    State::Ct1Sampled {
                        ek_seed,
                        hek,
                        encaps_secret: SecretBytes::from_slice(&secret[..]),
                        ct1: ct1.to_vec(),
                        ct1_encoder,
                        ek_decoder,
                    },
                )
            }
            State::Ct1Sampled {
                ek_seed,
                hek,
                encaps_secret,
                ct1,
                mut ct1_encoder,
                ek_decoder,
            } => {
                let chunk = ct1_encoder.next_chunk();
                (
                    Msg::new(epoch, MsgType::Ct1, Some(chunk)),
                    State::Ct1Sampled {
                        ek_seed,
                        hek,
                        encaps_secret,
                        ct1,
                        ct1_encoder,
                        ek_decoder,
                    },
                )
            }
            State::EkReceivedCt1Sampled {
                encaps_secret,
                ct1,
                ek_seed,
                ek_vector,
                mut ct1_encoder,
            } => {
                let chunk = ct1_encoder.next_chunk();
                (
                    Msg::new(epoch, MsgType::Ct1, Some(chunk)),
                    State::EkReceivedCt1Sampled {
                        encaps_secret,
                        ct1,
                        ek_seed,
                        ek_vector,
                        ct1_encoder,
                    },
                )
            }
            s @ State::Ct1Acknowledged { .. } => (Msg::new(epoch, MsgType::None, None), s),
            State::Ct2Sampled { mut ct2_encoder } => {
                let chunk = ct2_encoder.next_chunk();
                (
                    Msg::new(epoch, MsgType::Ct2, Some(chunk)),
                    State::Ct2Sampled { ct2_encoder },
                )
            }
        };
        self.state = next;
        Ok((msg, sending_epoch, output_key))
    }

    /// `Receive(state, msg) -> (receiving_epoch, output_key)`.
    ///
    /// `receiving_epoch` is `msg.epoch - 1` (see the module documentation).
    /// A message for another epoch than the one in progress changes nothing,
    /// as in the specification.
    pub(crate) fn receive(&mut self, msg: &Msg) -> Result<(u64, OutputKey)> {
        ensure!(
            msg.epoch >= 1,
            MalformedEncoding,
            "ic-ratchet: braid epoch zero"
        );
        ensure!(
            msg.epoch <= self.epoch + 1,
            InvalidParameter,
            "ic-ratchet: braid message from an epoch not yet reached"
        );
        ensure!(
            msg.kind.has_data() == msg.chunk.is_some(),
            MalformedEncoding,
            "ic-ratchet: braid message data"
        );
        let receiving_epoch = msg.epoch - 1;
        let epoch = self.epoch;
        let current = msg.epoch == epoch;
        let mut output_key: OutputKey = None;
        let state = core::mem::replace(&mut self.state, State::KeysUnsampled);
        let next = match state {
            s @ State::KeysUnsampled => s,
            State::KeysSampled {
                dk,
                ek_vector,
                header_encoder,
            } => {
                if current && msg.kind == MsgType::Ct1 {
                    let mut ct1_decoder = Decoder::new(CT1_SIZE);
                    ct1_decoder.add_chunk(msg.data()?);
                    // Transition (2)
                    State::HeaderSent {
                        dk,
                        ct1_decoder,
                        ek_encoder: Encoder::new(&ek_vector),
                    }
                } else {
                    State::KeysSampled {
                        dk,
                        ek_vector,
                        header_encoder,
                    }
                }
            }
            State::HeaderSent {
                dk,
                mut ct1_decoder,
                ek_encoder,
            } => {
                if current && msg.kind == MsgType::Ct1 {
                    ct1_decoder.add_chunk(msg.data()?);
                }
                match ct1_decoder.message() {
                    // Transition (3)
                    Some(ct1) => State::Ct1Received {
                        dk,
                        ct1,
                        ek_encoder,
                    },
                    None => State::HeaderSent {
                        dk,
                        ct1_decoder,
                        ek_encoder,
                    },
                }
            }
            State::Ct1Received {
                dk,
                ct1,
                ek_encoder,
            } => {
                if current && msg.kind == MsgType::Ct2 {
                    let mut ct2_decoder = Decoder::new(CT2_SIZE + mac_size(self.suite));
                    ct2_decoder.add_chunk(msg.data()?);
                    // Transition (4), and (5) at once if ct2 fits one chunk.
                    self.ek_sent_ct1_received(dk, ct1, ct2_decoder, &mut output_key)?
                } else {
                    State::Ct1Received {
                        dk,
                        ct1,
                        ek_encoder,
                    }
                }
            }
            State::EkSentCt1Received {
                dk,
                ct1,
                mut ct2_decoder,
            } => {
                if current && msg.kind == MsgType::Ct2 {
                    ct2_decoder.add_chunk(msg.data()?);
                }
                self.ek_sent_ct1_received(dk, ct1, ct2_decoder, &mut output_key)?
            }
            State::NoHeaderReceived { mut header_decoder } => {
                if current && msg.kind == MsgType::Hdr {
                    header_decoder.add_chunk(msg.data()?);
                }
                match header_decoder.message() {
                    Some(header_with_mac) => {
                        let (header, mac) = header_with_mac.split_at(HEADER_SIZE);
                        self.auth.vfy_hdr(epoch, header, mac)?;
                        let mut ek_seed = [0u8; 32];
                        ek_seed.copy_from_slice(&header[..32]);
                        let mut hek = [0u8; 32];
                        hek.copy_from_slice(&header[32..]);
                        // Transition (6)
                        State::HeaderReceived {
                            ek_seed,
                            hek,
                            ek_decoder: Decoder::new(EK_SIZE),
                        }
                    }
                    None => State::NoHeaderReceived { header_decoder },
                }
            }
            s @ State::HeaderReceived { .. } => s,
            State::Ct1Sampled {
                ek_seed,
                hek,
                encaps_secret,
                ct1,
                ct1_encoder,
                mut ek_decoder,
            } => {
                if current && msg.kind == MsgType::Ek {
                    ek_decoder.add_chunk(msg.data()?);
                    match ek_decoder.message() {
                        Some(ek_vector) => {
                            ensure!(
                                ek_hash(&ek_vector, &ek_seed) == hek,
                                AuthenticationFailed,
                                "ic-ratchet: braid EK integrity check failed"
                            );
                            // Transition (10)
                            State::EkReceivedCt1Sampled {
                                encaps_secret,
                                ct1,
                                ek_seed,
                                ek_vector,
                                ct1_encoder,
                            }
                        }
                        None => State::Ct1Sampled {
                            ek_seed,
                            hek,
                            encaps_secret,
                            ct1,
                            ct1_encoder,
                            ek_decoder,
                        },
                    }
                } else if current && msg.kind == MsgType::EkCt1Ack {
                    ek_decoder.add_chunk(msg.data()?);
                    match ek_decoder.message() {
                        Some(ek_vector) => {
                            ensure!(
                                ek_hash(&ek_vector, &ek_seed) == hek,
                                AuthenticationFailed,
                                "ic-ratchet: braid EK integrity check failed"
                            );
                            // Transition (9)
                            self.ct2_sampled(&encaps_secret, &ek_seed, &ek_vector, &ct1)?
                        }
                        // Transition (8)
                        None => State::Ct1Acknowledged {
                            ek_seed,
                            hek,
                            encaps_secret,
                            ct1,
                            ek_decoder,
                        },
                    }
                } else {
                    State::Ct1Sampled {
                        ek_seed,
                        hek,
                        encaps_secret,
                        ct1,
                        ct1_encoder,
                        ek_decoder,
                    }
                }
            }
            State::EkReceivedCt1Sampled {
                encaps_secret,
                ct1,
                ek_seed,
                ek_vector,
                ct1_encoder,
            } => {
                if current && matches!(msg.kind, MsgType::EkCt1Ack | MsgType::Ct1Ack) {
                    // Transition (12)
                    self.ct2_sampled(&encaps_secret, &ek_seed, &ek_vector, &ct1)?
                } else {
                    State::EkReceivedCt1Sampled {
                        encaps_secret,
                        ct1,
                        ek_seed,
                        ek_vector,
                        ct1_encoder,
                    }
                }
            }
            State::Ct1Acknowledged {
                ek_seed,
                hek,
                encaps_secret,
                ct1,
                mut ek_decoder,
            } => {
                if current && matches!(msg.kind, MsgType::EkCt1Ack | MsgType::Ek) {
                    ek_decoder.add_chunk(msg.data()?);
                }
                match ek_decoder.message() {
                    Some(ek_vector) => {
                        ensure!(
                            ek_hash(&ek_vector, &ek_seed) == hek,
                            AuthenticationFailed,
                            "ic-ratchet: braid EK integrity check failed"
                        );
                        // Transition (11)
                        self.ct2_sampled(&encaps_secret, &ek_seed, &ek_vector, &ct1)?
                    }
                    None => State::Ct1Acknowledged {
                        ek_seed,
                        hek,
                        encaps_secret,
                        ct1,
                        ek_decoder,
                    },
                }
            }
            State::Ct2Sampled { ct2_encoder } => {
                if msg.epoch == epoch + 1 {
                    // Transition (13)
                    self.epoch = epoch + 1;
                    State::KeysUnsampled
                } else {
                    State::Ct2Sampled { ct2_encoder }
                }
            }
        };
        self.state = next;
        Ok((receiving_epoch, output_key))
    }

    /// `EkSentCt1Received`'s receive once `ct2` may be complete: decapsulate,
    /// update the authenticator, verify, emit, and move to the next epoch
    /// (transition 5); otherwise stay.
    fn ek_sent_ct1_received(
        &mut self,
        dk: SecretBytes,
        ct1: Vec<u8>,
        ct2_decoder: Decoder,
        output_key: &mut OutputKey,
    ) -> Result<State> {
        let Some(ct2_with_mac) = ct2_decoder.message() else {
            return Ok(State::EkSentCt1Received {
                dk,
                ct1,
                ct2_decoder,
            });
        };
        let (ct2, mac) = ct2_with_mac.split_at(CT2_SIZE);
        let mut ct = [0u8; kem::CIPHERTEXT_LEN];
        ct[..CT1_SIZE].copy_from_slice(&ct1);
        ct[CT1_SIZE..].copy_from_slice(ct2);
        let mut dk_arr = Zeroizing::new([0u8; kem::DECAPS_KEY_LEN]);
        ensure!(
            dk.len() == kem::DECAPS_KEY_LEN,
            Internal,
            "ic-ratchet: braid dk length"
        );
        dk_arr.copy_from_slice(&dk);
        let mut ss = key32();
        MlKem1024::decapsulate(&dk_arr, &ct, &mut ss)?;
        let epoch = self.epoch;
        let ss = kdf_ok(self.suite, &ss, epoch)?;
        self.auth.update(epoch, &ss)?;
        self.auth.vfy_ct(epoch, &ct, mac)?;
        *output_key = Some((epoch, ss));
        self.epoch = epoch + 1;
        Ok(State::NoHeaderReceived {
            header_decoder: Decoder::new(HEADER_SIZE + mac_size(self.suite)),
        })
    }

    /// Complete the encapsulation, MAC `ct1 || ct2`, and start sending `ct2`.
    fn ct2_sampled(
        &self,
        encaps_secret: &SecretBytes,
        ek_seed: &[u8; 32],
        ek_vector: &[u8],
        ct1: &[u8],
    ) -> Result<State> {
        let ct2 = encaps2(encaps_secret, ek_seed, ek_vector)?;
        let mut ct = Vec::with_capacity(CT1_SIZE + CT2_SIZE);
        ct.extend_from_slice(ct1);
        ct.extend_from_slice(&ct2);
        let mac = self.auth.mac_ct(self.epoch, &ct)?;
        let mut payload = ct2.to_vec();
        payload.extend_from_slice(&mac);
        Ok(State::Ct2Sampled {
            ct2_encoder: Encoder::new(&payload),
        })
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u64(self.epoch)
            .raw(&self.auth.root_key[..])
            .raw(&self.auth.mac_key[..]);
        match &self.state {
            State::KeysUnsampled => {
                w.u8(0);
            }
            State::KeysSampled {
                dk,
                ek_vector,
                header_encoder,
            } => {
                w.u8(1).raw(dk).raw(ek_vector);
                header_encoder.encode_state(w);
            }
            State::HeaderSent {
                dk,
                ct1_decoder,
                ek_encoder,
            } => {
                w.u8(2).raw(dk);
                ct1_decoder.encode_state(w);
                ek_encoder.encode_state(w);
            }
            State::Ct1Received {
                dk,
                ct1,
                ek_encoder,
            } => {
                w.u8(3).raw(dk).raw(ct1);
                ek_encoder.encode_state(w);
            }
            State::EkSentCt1Received {
                dk,
                ct1,
                ct2_decoder,
            } => {
                w.u8(4).raw(dk).raw(ct1);
                ct2_decoder.encode_state(w);
            }
            State::NoHeaderReceived { header_decoder } => {
                w.u8(5);
                header_decoder.encode_state(w);
            }
            State::HeaderReceived {
                ek_seed,
                hek,
                ek_decoder,
            } => {
                w.u8(6).raw(ek_seed).raw(hek);
                ek_decoder.encode_state(w);
            }
            State::Ct1Sampled {
                ek_seed,
                hek,
                encaps_secret,
                ct1,
                ct1_encoder,
                ek_decoder,
            } => {
                w.u8(7).raw(ek_seed).raw(hek).raw(encaps_secret).raw(ct1);
                ct1_encoder.encode_state(w);
                ek_decoder.encode_state(w);
            }
            State::EkReceivedCt1Sampled {
                encaps_secret,
                ct1,
                ek_seed,
                ek_vector,
                ct1_encoder,
            } => {
                w.u8(8)
                    .raw(encaps_secret)
                    .raw(ct1)
                    .raw(ek_seed)
                    .raw(ek_vector);
                ct1_encoder.encode_state(w);
            }
            State::Ct1Acknowledged {
                ek_seed,
                hek,
                encaps_secret,
                ct1,
                ek_decoder,
            } => {
                w.u8(9).raw(ek_seed).raw(hek).raw(encaps_secret).raw(ct1);
                ek_decoder.encode_state(w);
            }
            State::Ct2Sampled { ct2_encoder } => {
                w.u8(10);
                ct2_encoder.encode_state(w);
            }
        }
    }

    /// The braid's body; its suite comes from the session around it.
    pub(crate) fn decode(r: &mut Reader<'_>, suite: Suite) -> Result<Self> {
        let epoch = r.u64()?;
        ensure!(epoch >= 1, MalformedEncoding, "ic-ratchet: braid epoch");
        let auth = Authenticator {
            suite,
            root_key: r.key()?,
            mac_key: r.key()?,
        };
        let dk = |r: &mut Reader<'_>| -> Result<SecretBytes> {
            Ok(SecretBytes::from_slice(r.take(kem::DECAPS_KEY_LEN)?))
        };
        let es = |r: &mut Reader<'_>| -> Result<SecretBytes> {
            Ok(SecretBytes::from_slice(r.take(kem::ENCAPS_SECRET_LEN)?))
        };
        let state = match r.u8()? {
            0 => State::KeysUnsampled,
            1 => State::KeysSampled {
                dk: dk(r)?,
                ek_vector: r.take(EK_SIZE)?.to_vec(),
                header_encoder: Encoder::decode_state(r)?,
            },
            2 => State::HeaderSent {
                dk: dk(r)?,
                ct1_decoder: Decoder::decode_state(r, CT1_SIZE)?,
                ek_encoder: Encoder::decode_state(r)?,
            },
            3 => State::Ct1Received {
                dk: dk(r)?,
                ct1: r.take(CT1_SIZE)?.to_vec(),
                ek_encoder: Encoder::decode_state(r)?,
            },
            4 => State::EkSentCt1Received {
                dk: dk(r)?,
                ct1: r.take(CT1_SIZE)?.to_vec(),
                ct2_decoder: Decoder::decode_state(r, CT2_SIZE + mac_size(suite))?,
            },
            5 => State::NoHeaderReceived {
                header_decoder: Decoder::decode_state(r, HEADER_SIZE + mac_size(suite))?,
            },
            6 => State::HeaderReceived {
                ek_seed: r.array()?,
                hek: r.array()?,
                ek_decoder: Decoder::decode_state(r, EK_SIZE)?,
            },
            7 => State::Ct1Sampled {
                ek_seed: r.array()?,
                hek: r.array()?,
                encaps_secret: es(r)?,
                ct1: r.take(CT1_SIZE)?.to_vec(),
                ct1_encoder: Encoder::decode_state(r)?,
                ek_decoder: Decoder::decode_state(r, EK_SIZE)?,
            },
            8 => State::EkReceivedCt1Sampled {
                encaps_secret: es(r)?,
                ct1: r.take(CT1_SIZE)?.to_vec(),
                ek_seed: r.array()?,
                ek_vector: r.take(EK_SIZE)?.to_vec(),
                ct1_encoder: Encoder::decode_state(r)?,
            },
            9 => State::Ct1Acknowledged {
                ek_seed: r.array()?,
                hek: r.array()?,
                encaps_secret: es(r)?,
                ct1: r.take(CT1_SIZE)?.to_vec(),
                ek_decoder: Decoder::decode_state(r, EK_SIZE)?,
            },
            10 => State::Ct2Sampled {
                ct2_encoder: Encoder::decode_state(r)?,
            },
            _ => return Err(ic_core::err!(MalformedEncoding, "ic-ratchet: braid state")),
        };
        Ok(Self {
            suite,
            epoch,
            auth,
            state,
        })
    }

    /// The state's name, for tests.
    #[cfg(test)]
    pub(crate) fn state_name(&self) -> &'static str {
        match self.state {
            State::KeysUnsampled => "KeysUnsampled",
            State::KeysSampled { .. } => "KeysSampled",
            State::HeaderSent { .. } => "HeaderSent",
            State::Ct1Received { .. } => "Ct1Received",
            State::EkSentCt1Received { .. } => "EkSentCt1Received",
            State::NoHeaderReceived { .. } => "NoHeaderReceived",
            State::HeaderReceived { .. } => "HeaderReceived",
            State::Ct1Sampled { .. } => "Ct1Sampled",
            State::EkReceivedCt1Sampled { .. } => "EkReceivedCt1Sampled",
            State::Ct1Acknowledged { .. } => "Ct1Acknowledged",
            State::Ct2Sampled { .. } => "Ct2Sampled",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng(label: &[u8]) -> ic_drbg::Rng {
        ic_drbg::Rng::from_entropy(&[0x42u8; 32], label).unwrap()
    }

    /// The keys one side emitted, with their epochs.
    type Keys = Vec<(u64, [u8; 32])>;

    /// Run two Braids against each other with messages delivered according to
    /// `deliver(round, from_alice)`, and return the keys each emitted.
    fn run(suite: Suite, rounds: usize, deliver: impl Fn(usize, bool) -> bool) -> (Keys, Keys) {
        let mut r = rng(b"braid");
        let sk = Zeroizing::new([7u8; 32]);
        let mut a = Braid::init_alice(suite, &sk).unwrap();
        let mut b = Braid::init_bob(suite, &sk).unwrap();
        let (mut ka, mut kb) = (Vec::new(), Vec::new());
        for round in 0..rounds {
            let (m, se, out) = a.send(&mut r).unwrap();
            assert!(se < a.epoch() || se == a.epoch() - 1);
            if let Some((e, k)) = out {
                ka.push((e, *k));
            }
            if deliver(round, true) {
                let (re, out) = b.receive(&m).unwrap();
                assert_eq!(re, se, "epoch agreement");
                if let Some((e, k)) = out {
                    kb.push((e, *k));
                }
            }
            let (m, se, out) = b.send(&mut r).unwrap();
            if let Some((e, k)) = out {
                kb.push((e, *k));
            }
            if deliver(round, false) {
                let (re, out) = a.receive(&m).unwrap();
                assert_eq!(re, se, "epoch agreement");
                if let Some((e, k)) = out {
                    ka.push((e, *k));
                }
            }
        }
        (ka, kb)
    }

    #[test]
    fn both_sides_emit_the_same_keys_for_consecutive_epochs() {
        for suite in Suite::PREFERENCE {
            let (ka, kb) = run(suite, 400, |_, _| true);
            assert!(ka.len() >= 4, "{} epochs", ka.len());
            let n = ka.len().min(kb.len());
            assert_eq!(ka[..n], kb[..n]);
            for (i, (e, _)) in ka.iter().enumerate() {
                assert_eq!(*e, i as u64 + 1, "epochs without gaps");
            }
            // Per-epoch keys differ.
            assert_ne!(ka[0].1, ka[1].1);
        }
        // The suites' keys differ from the same inputs.
        let (kx, _) = run(Suite::X25519, 400, |_, _| true);
        let (kc, _) = run(Suite::Cnsa2, 400, |_, _| true);
        assert_ne!(kx[0].1, kc[0].1);
    }

    #[test]
    fn epochs_advance_under_loss() {
        // Drop roughly a third of the messages each way.
        for suite in Suite::PREFERENCE {
            let (ka, kb) = run(suite, 900, |round, from_a| {
                !(round * 7 + from_a as usize * 3).is_multiple_of(3)
            });
            assert!(ka.len() >= 3, "{} epochs", ka.len());
            let n = ka.len().min(kb.len());
            assert_eq!(ka[..n], kb[..n]);
        }
    }

    #[test]
    fn a_wrong_shared_secret_fails_the_header_mac() {
        let mut r = rng(b"braid-mac");
        for (sa, sb, ka, kb) in [
            (Suite::X25519, Suite::X25519, 1u8, 2u8),
            (Suite::Cnsa2, Suite::Cnsa2, 1, 2),
            // Same key, other suite: the MAC (and its length) differ.
            (Suite::Cnsa2, Suite::X25519, 1, 1),
            (Suite::X25519, Suite::Cnsa2, 1, 1),
        ] {
            let mut a = Braid::init_alice(sa, &Zeroizing::new([ka; 32])).unwrap();
            let mut b = Braid::init_bob(sb, &Zeroizing::new([kb; 32])).unwrap();
            let mut failed = false;
            for _ in 0..4 {
                let (m, _, _) = a.send(&mut r).unwrap();
                if b.receive(&m).is_err() {
                    failed = true;
                    break;
                }
            }
            assert!(failed, "a header under another key or suite was accepted");
        }
    }

    #[test]
    fn state_survives_encoding_at_every_step() {
        for suite in Suite::PREFERENCE {
            let mut r = rng(b"braid-encode");
            let sk = Zeroizing::new([9u8; 32]);
            let mut a = Braid::init_alice(suite, &sk).unwrap();
            let mut b = Braid::init_bob(suite, &sk).unwrap();
            let mut seen = alloc::collections::BTreeSet::new();
            for _ in 0..200 {
                for p in [&mut a, &mut b] {
                    seen.insert(p.state_name());
                    let mut w = Writer::new();
                    p.encode(&mut w);
                    let v = w.into_vec();
                    let mut rd = Reader::new(&v);
                    *p = Braid::decode(&mut rd, suite).unwrap();
                    rd.finish().unwrap();
                }
                let (m, _, _) = a.send(&mut r).unwrap();
                b.receive(&m).unwrap();
                let (m, _, _) = b.send(&mut r).unwrap();
                a.receive(&m).unwrap();
            }
            assert!(seen.len() >= 8, "states visited: {seen:?}");
        }
    }
}
