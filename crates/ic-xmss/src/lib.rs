//! XMSS and XMSS^MT signature verification: RFC 8391, with the parameter
//! sets NIST SP 800-208 approves.
//!
//! XMSS is a hash-based signature scheme. Its security rests on a hash
//! function alone, which is why CNSA 2.0 names it, beside LMS, for signing
//! firmware and software: a quantum computer that breaks RSA and elliptic
//! curves does not break it. XMSS^MT stacks XMSS trees so that a key can sign
//! more messages.
//!
//! ```
//! # fn main() -> ic_core::Result<()> {
//! # let (public_key, message, signature) = ic_xmss::example();
//! ic_xmss::verify(&public_key, &message, &signature)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Verification only, and why
//!
//! This crate does not sign. An XMSS private key is a set of one-time WOTS+
//! keys, and signing twice with the same one lets a forger combine the two
//! signatures into a third: the scheme fails completely, not gradually.
//! Keeping the index of the next unused key correct across crashes, backups,
//! restores and copies is a property of a device, not of a function, and SP
//! 800-208 requires that key generation and signing happen inside a hardware
//! cryptographic module for that reason. A library function that signed
//! would be an invitation to do it wrong. Verifying has no state and no
//! secret, and is all a system that checks signed firmware needs.
//!
//! # What is accepted
//!
//! The twelve XMSS and thirty-two XMSS^MT parameter sets of SP 800-208
//! section 5: SHA-256 (n = 32), SHA-256/192, SHAKE256/256 and SHAKE256/192,
//! all with w = 16, at tree heights 10, 16 and 20 for XMSS and total heights
//! 20, 40 and 60 in two to twelve layers for XMSS^MT. The SHA-256 sets are
//! RFC 8391's; the other three hashes are SP 800-208's, with the type codes
//! it assigns.
//!
//! RFC 8391's sets over SHA-512, SHAKE128 and SHAKE256 with n = 64 are
//! refused as `Unsupported`: SP 800-208 section 5, footnote 5, says they "are
//! not approved for use by this Special Publication".
//!
//! XMSS and XMSS^MT number their type codes independently -- 0x00000001 is
//! XMSS-SHA2_10_256 and also XMSSMT-SHA2_20/2_256 -- so a key does not say
//! which scheme it is for. [`verify`] takes XMSS keys and [`verify_mt`]
//! takes XMSS^MT keys; X.509 tells them apart by RFC 9802's two object
//! identifiers.
//!
//! # Wire format
//!
//! A public key is RFC 8391's: the four-byte type code, then the root and
//! the public seed, `4 + 2n` bytes. A signature is RFC 8391 section 4.1.8's
//! or 4.2.3's: the leaf index (four bytes for XMSS, `ceil(h / 8)` for
//! XMSS^MT), the randomizer `r`, then each layer's WOTS+ signature and
//! authentication path. A signature carries no type code; RFC 9802 places
//! these bytes in a certificate's signature unchanged.
//!
//! # Failure
//!
//! A public key that is not a well-formed key for a parameter set here is
//! refused as such: `MalformedEncoding`, or `Unsupported` for a type code
//! this crate does not accept. Everything wrong with a signature -- its
//! length, an index past the last leaf, the hashes themselves -- is
//! `AuthenticationFailed`, undistinguished, since the signature is the
//! attacker's to choose. Nothing here allocates or panics, and the work is
//! bounded by the parameter sets: at most `len * 15` chain steps per layer.
//!
//! # Timing
//!
//! Verification handles only public values -- the key, the message and the
//! signature -- so it is variable-time by design: the number of hash calls
//! depends on the message digest and the tree on the leaf index. The final
//! comparison is constant-time all the same.
//!
//! # Verification of this crate
//!
//! RFC 9802's two certificate examples, liboqs's known-answer files for
//! every approved XMSS set and the eight XMSS^MT SHA-256 sets, and the
//! outputs of the reference implementation's `test/vectors.c` for XMSS^MT
//! over SHA-256/192, SHAKE256/256 and SHAKE256/192, reproduced in full by an
//! independent transcription of the RFC. See `scripts/gen_xmss_vectors.py`
//! and `docs/FIPS.md`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

use ic_core::traits::internal::{Digest, Xof};

use ic_core::traits::{Algorithm, SelfTest};
use ic_core::{ensure, err, Result};
use ic_hash::{Sha256, Shake256};

/// The longest hash output among the approved parameter sets.
const MAX_N: usize = 32;
/// The most WOTS+ chains among the approved parameter sets: `len` for n = 32.
const MAX_LEN: usize = 67;
/// The Winternitz parameter. Every set in RFC 8391 and SP 800-208 uses 16.
const W: u32 = 16;
/// `lg(w)`.
const LOG_W: usize = 4;

/// The domain-separation prefixes of RFC 8391 section 5.1, `toByte(x, padding_len)`.
const PAD_F: u8 = 0;
const PAD_H: u8 = 1;
const PAD_HASH: u8 = 2;
const PAD_PRF: u8 = 3;

/// XMSS and XMSS^MT, for the ontology and the self-test table.
pub struct Xmss;

impl Algorithm for Xmss {
    const ID: &'static str = "xmss";
    const NAME: &'static str = "XMSS and XMSS^MT hash-based signatures (verification)";
}

/// A hash function of SP 800-208 section 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// SHA-256, 32 bytes.
    Sha256,
    /// SHA-256 truncated to its first 24 bytes.
    Sha256_192,
    /// The first 32 bytes of SHAKE256.
    Shake256_256,
    /// The first 24 bytes of SHAKE256.
    Shake256_192,
}

impl Hash {
    /// The output length in bytes, `n` in RFC 8391.
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake256_256 => 32,
            Self::Sha256_192 | Self::Shake256_192 => 24,
        }
    }

    /// The hash's name, as SP 800-208 spells it.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha256_192 => "sha256/192",
            Self::Shake256_256 => "shake256/256",
            Self::Shake256_192 => "shake256/192",
        }
    }

    /// The width of the prefix `toByte(x, padding_len)` in F, H, H_msg and PRF. RFC
    /// 8391 section 5.1 uses n bytes, 32 here; SP 800-208 sections 5.2 and
    /// 5.4 use four bytes for both 192-bit hashes, not 24.
    const fn padding_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake256_256 => 32,
            Self::Sha256_192 | Self::Shake256_192 => 4,
        }
    }

    /// A hash with the prefix `toByte(kind, padding_len())` already absorbed.
    fn keyed(self, kind: u8) -> Hasher {
        let mut h = match self {
            Self::Sha256 | Self::Sha256_192 => Hasher::Sha(Sha256::new()),
            Self::Shake256_256 | Self::Shake256_192 => Hasher::Shake(Shake256::default()),
        };
        let mut prefix = [0u8; 32];
        let len = self.padding_len();
        prefix[len - 1] = kind;
        h.update(&prefix[..len]);
        h
    }
}

/// A hash in progress, for inputs assembled a piece at a time.
#[derive(Clone)]
enum Hasher {
    Sha(Sha256),
    Shake(Shake256),
}

impl Hasher {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha(h) => h.update(data),
            Self::Shake(h) => Xof::update(h, data),
        }
    }

    /// Write the first `out.len()` bytes of the digest, which is at most 32.
    fn finish(self, out: &mut [u8]) {
        match self {
            Self::Sha(h) => out.copy_from_slice(&h.finalize().as_ref()[..out.len()]),
            Self::Shake(h) => h.finalize_xof(out),
        }
    }
}

/// A parameter set: SP 800-208 tables 10 to 17.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Set {
    hash: Hash,
    /// Total tree height.
    h: u32,
    /// Layers: 1 for XMSS.
    d: u32,
    /// XMSS^MT rather than XMSS, which decides the width of the index.
    multi: bool,
}

/// Why a type code was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeError {
    /// No parameter set of RFC 8391 or SP 800-208 has this code.
    Unknown,
    /// An RFC 8391 set that SP 800-208 does not approve.
    NotApproved,
}

/// XMSS^MT's eight shapes `(h, d)`, in type-code order within each hash:
/// RFC 8391 table 3 and SP 800-208 tables 11, 13, 15 and 17.
const MT_SHAPES: [(u32, u32); 8] = [
    (20, 2),
    (20, 4),
    (40, 2),
    (40, 4),
    (40, 8),
    (60, 3),
    (60, 6),
    (60, 12),
];

impl Set {
    /// An XMSS type code: SP 800-208 tables 10, 12, 14 and 16.
    fn xmss(typecode: u32) -> core::result::Result<Self, TypeError> {
        let (hash, base) = match typecode {
            0x01..=0x03 => (Hash::Sha256, 0x01),
            0x0d..=0x0f => (Hash::Sha256_192, 0x0d),
            0x10..=0x12 => (Hash::Shake256_256, 0x10),
            0x13..=0x15 => (Hash::Shake256_192, 0x13),
            // RFC 8391 table 2: XMSS-SHA2_*_512, XMSS-SHAKE_*_256 (SHAKE128)
            // and XMSS-SHAKE_*_512.
            0x04..=0x0c => return Err(TypeError::NotApproved),
            _ => return Err(TypeError::Unknown),
        };
        let h = [10, 16, 20][(typecode - base) as usize];
        Ok(Self {
            hash,
            h,
            d: 1,
            multi: false,
        })
    }

    /// An XMSS^MT type code: SP 800-208 tables 11, 13, 15 and 17.
    fn xmssmt(typecode: u32) -> core::result::Result<Self, TypeError> {
        let (hash, base) = match typecode {
            0x01..=0x08 => (Hash::Sha256, 0x01),
            0x21..=0x28 => (Hash::Sha256_192, 0x21),
            0x29..=0x30 => (Hash::Shake256_256, 0x29),
            0x31..=0x38 => (Hash::Shake256_192, 0x31),
            // RFC 8391 table 3: XMSSMT-SHA2_*_512, XMSSMT-SHAKE_*_256
            // (SHAKE128) and XMSSMT-SHAKE_*_512.
            0x09..=0x20 => return Err(TypeError::NotApproved),
            _ => return Err(TypeError::Unknown),
        };
        let (h, d) = MT_SHAPES[(typecode - base) as usize];
        Ok(Self {
            hash,
            h,
            d,
            multi: true,
        })
    }

    const fn n(&self) -> usize {
        self.hash.output_len()
    }

    /// `len_1 = ceil(8n / lg(w))`, RFC 8391 section 3.1.1.
    const fn len1(&self) -> usize {
        (8 * self.n()).div_ceil(LOG_W)
    }

    /// `len_2 = floor(lg(len_1 * (w - 1)) / lg(w)) + 1`, RFC 8391 section
    /// 3.1.1, with the floor of the logarithm taken in integers.
    const fn len2(&self) -> usize {
        let max = self.len1() * (W as usize - 1);
        let floor_lg = (usize::BITS - 1 - max.leading_zeros()) as usize;
        floor_lg / LOG_W + 1
    }

    /// Number of WOTS+ chains.
    const fn len(&self) -> usize {
        self.len1() + self.len2()
    }

    /// Height of each tree.
    const fn tree_height(&self) -> u32 {
        self.h / self.d
    }

    /// Width of the leaf index in a signature.
    const fn index_len(&self) -> usize {
        if self.multi {
            (self.h as usize).div_ceil(8)
        } else {
            4
        }
    }

    const fn public_key_len(&self) -> usize {
        4 + 2 * self.n()
    }

    /// RFC 8391 sections 4.1.8 and 4.2.3.
    const fn signature_len(&self) -> usize {
        let n = self.n();
        self.index_len() + n + (self.h as usize + self.d as usize * self.len()) * n
    }
}

/// A 32-byte hash address, RFC 8391 section 2.5, as its eight words.
#[derive(Debug, Clone, Copy)]
struct Adrs([u32; 8]);

impl Adrs {
    /// The address of one tree: its layer and its index within the layer.
    fn tree(layer: u32, tree: u64) -> Self {
        let mut w = [0u32; 8];
        w[0] = layer;
        w[1] = (tree >> 32) as u32;
        w[2] = tree as u32;
        Self(w)
    }

    /// `setType`, which RFC 8391 section 2.5 says also zeroes the four words
    /// after the type.
    fn set_type(&mut self, kind: u32) {
        self.0[3] = kind;
        self.0[4..].fill(0);
    }

    /// The OTS address of a type-0 address, or the L-tree address of a
    /// type-1 address.
    fn set_key_pair(&mut self, i: u32) {
        self.0[4] = i;
    }

    /// The chain address of a type-0 address, or the tree height of a type-1
    /// or type-2 address.
    fn set_word5(&mut self, v: u32) {
        self.0[5] = v;
    }

    /// The hash address of a type-0 address, or the tree index of a type-1 or
    /// type-2 address.
    fn set_word6(&mut self, v: u32) {
        self.0[6] = v;
    }

    fn set_key_and_mask(&mut self, v: u32) {
        self.0[7] = v;
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.0) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// The keyed functions of one public key.
struct Keyed {
    hash: Hash,
    n: usize,
    /// PRF with `toByte(3, padding_len) || SEED` absorbed: every PRF call under one key
    /// shares that prefix, and for SHA-256 with n = 32 it is exactly one block.
    prf: Hasher,
}

type Node = [u8; MAX_N];

impl Keyed {
    fn new(hash: Hash, seed: &[u8]) -> Self {
        let mut prf = hash.keyed(PAD_PRF);
        prf.update(seed);
        Self {
            hash,
            n: hash.output_len(),
            prf,
        }
    }

    /// `PRF(SEED, ADRS)`.
    fn prf(&self, adrs: Adrs) -> Node {
        let mut h = self.prf.clone();
        h.update(&adrs.to_bytes());
        let mut out = [0u8; MAX_N];
        h.finish(&mut out[..self.n]);
        out
    }

    /// One step of RFC 8391 algorithm 2: `F(KEY, X XOR BM)`, with the key
    /// and the bitmask drawn from PRF at `adrs`, in place.
    fn f(&self, adrs: &mut Adrs, x: &mut Node) {
        adrs.set_key_and_mask(0);
        let key = self.prf(*adrs);
        adrs.set_key_and_mask(1);
        let mask = self.prf(*adrs);
        for (b, m) in x.iter_mut().zip(mask).take(self.n) {
            *b ^= m;
        }
        let mut h = self.hash.keyed(PAD_F);
        h.update(&key[..self.n]);
        h.update(&x[..self.n]);
        h.finish(&mut x[..self.n]);
    }

    /// `RAND_HASH`, RFC 8391 algorithm 7.
    fn rand_hash(&self, adrs: &mut Adrs, left: &[u8], right: &[u8]) -> Node {
        let n = self.n;
        adrs.set_key_and_mask(0);
        let key = self.prf(*adrs);
        adrs.set_key_and_mask(1);
        let mask0 = self.prf(*adrs);
        adrs.set_key_and_mask(2);
        let mask1 = self.prf(*adrs);
        let mut input = [0u8; 2 * MAX_N];
        for i in 0..n {
            input[i] = left[i] ^ mask0[i];
            input[n + i] = right[i] ^ mask1[i];
        }
        let mut h = self.hash.keyed(PAD_H);
        h.update(&key[..n]);
        h.update(&input[..2 * n]);
        let mut out = [0u8; MAX_N];
        h.finish(&mut out[..n]);
        out
    }

    /// `chain(X, start, steps)`, RFC 8391 algorithm 2. The caller keeps
    /// `start + steps` at most `w - 1`.
    fn chain(&self, x: &mut Node, start: u32, steps: u32, adrs: &mut Adrs) {
        for k in start..start + steps {
            adrs.set_word6(k);
            self.f(adrs, x);
        }
    }
}

/// The chain lengths a WOTS+ signature encodes for `m`: `len_1` base-w
/// digits of `m`, then `len_2` digits of the checksum. RFC 8391 algorithms 5
/// and 6, which share this step.
fn digits(set: &Set, m: &[u8], out: &mut [u8; MAX_LEN]) {
    let (len1, len2) = (set.len1(), set.len2());
    // base_w(M, 16, len_1): two digits per byte, high nibble first.
    for (i, d) in out[..len1].iter_mut().enumerate() {
        *d = (m[i / 2] >> (4 - 4 * (i % 2))) & 0x0f;
    }
    let mut csum: u32 = out[..len1].iter().map(|&d| W - 1 - d as u32).sum();
    // csum << (8 - ((len_2 * lg(w)) % 8)), then base_w(toByte(csum,
    // ceil(len_2 * lg(w) / 8)), w, len_2): the top len_2 nibbles.
    let bits = len2 * LOG_W;
    csum <<= 8 - (bits % 8);
    let total = bits.div_ceil(8) * 8;
    for (j, d) in out[len1..len1 + len2].iter_mut().enumerate() {
        *d = ((csum >> (total - LOG_W * (j + 1))) & 0x0f) as u8;
    }
}

/// `XMSS_rootFromSig`, RFC 8391 algorithm 13: the root of one tree from a
/// leaf index, a WOTS+ signature on `m`, and an authentication path.
fn root_from_sig(
    set: &Set,
    keyed: &Keyed,
    leaf: u32,
    sig_ots: &[u8],
    auth: &[u8],
    m: &[u8],
    mut adrs: Adrs,
) -> Node {
    let n = set.n();
    let len = set.len();

    // WOTS_pkFromSig, algorithm 6.
    adrs.set_type(0);
    adrs.set_key_pair(leaf);
    let mut lengths = [0u8; MAX_LEN];
    digits(set, m, &mut lengths);
    let mut pk = [[0u8; MAX_N]; MAX_LEN];
    for (i, (node, chunk)) in pk.iter_mut().zip(sig_ots.chunks_exact(n)).enumerate() {
        node[..n].copy_from_slice(chunk);
        adrs.set_word5(i as u32);
        let start = lengths[i] as u32;
        keyed.chain(node, start, W - 1 - start, &mut adrs);
    }

    // ltree, algorithm 8: compress the len public-key values to one leaf.
    adrs.set_type(1);
    adrs.set_key_pair(leaf);
    let mut remaining = len;
    let mut height = 0;
    while remaining > 1 {
        adrs.set_word5(height);
        for i in 0..remaining / 2 {
            adrs.set_word6(i as u32);
            pk[i] = keyed.rand_hash(&mut adrs, &pk[2 * i][..n], &pk[2 * i + 1][..n]);
        }
        if remaining % 2 == 1 {
            pk[remaining / 2] = pk[remaining - 1];
        }
        remaining = remaining.div_ceil(2);
        height += 1;
    }
    let mut node = pk[0];

    // Up the tree, algorithm 13's loop. The index of a parent is the child's
    // halved, whichever side the child is on.
    adrs.set_type(2);
    for (k, sibling) in auth.chunks_exact(n).enumerate() {
        adrs.set_word5(k as u32);
        adrs.set_word6(leaf >> (k + 1));
        node = if (leaf >> k) & 1 == 0 {
            keyed.rand_hash(&mut adrs, &node[..n], sibling)
        } else {
            keyed.rand_hash(&mut adrs, sibling, &node[..n])
        };
    }
    node
}

/// RFC 8391 algorithms 14 and 17: whether `signature` is the key's over
/// `message`. `None` for anything wrong with the signature.
fn verify_with(set: &Set, public_key: &[u8], message: &[u8], signature: &[u8]) -> Option<()> {
    let n = set.n();
    if signature.len() != set.signature_len() {
        return None;
    }
    let root = &public_key[4..4 + n];
    let seed = &public_key[4 + n..];

    let index_len = set.index_len();
    let mut index_bytes = [0u8; 8];
    index_bytes[8 - index_len..].copy_from_slice(&signature[..index_len]);
    let index = u64::from_be_bytes(index_bytes);
    // An index past the last leaf is refused before it is used. RFC 8391
    // does not say so, but no such signature can verify, and a tree index
    // computed from one would address a tree that does not exist.
    if index >> set.h != 0 {
        return None;
    }
    let r = &signature[index_len..index_len + n];

    // M' = H_msg(r || getRoot(PK) || toByte(idx_sig, n), M).
    let mut index_n = [0u8; MAX_N];
    index_n[n - 8..n].copy_from_slice(&index.to_be_bytes());
    let mut h = set.hash.keyed(PAD_HASH);
    h.update(r);
    h.update(root);
    h.update(&index_n[..n]);
    h.update(message);
    let mut node = [0u8; MAX_N];
    h.finish(&mut node[..n]);

    let keyed = Keyed::new(set.hash, seed);
    let tree_height = set.tree_height();
    let ots_len = set.len() * n;
    let auth_len = tree_height as usize * n;
    let mut tree = index;
    let mut rest = &signature[index_len + n..];
    for layer in 0..set.d {
        let leaf = (tree & ((1u64 << tree_height) - 1)) as u32;
        tree >>= tree_height;
        let (sig_ots, after) = rest.split_at(ots_len);
        let (auth, after) = after.split_at(auth_len);
        rest = after;
        node = root_from_sig(
            set,
            &keyed,
            leaf,
            sig_ots,
            auth,
            &node[..n],
            Adrs::tree(layer, tree),
        );
    }
    // Neither side is secret; the comparison is constant-time because there
    // is no reason for it not to be.
    ic_core::ct::verify(&node[..n], root).then_some(())
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// The parameter set of a public key, checked against its length.
fn parse_key(public_key: &[u8], multi: bool) -> Result<Set> {
    let typecode = u32_at(public_key, 0)
        .ok_or_else(|| err!(MalformedEncoding, "xmss public key is malformed"))?;
    let set = if multi {
        Set::xmssmt(typecode)
    } else {
        Set::xmss(typecode)
    }
    .map_err(|e| match e {
        TypeError::Unknown => err!(Unsupported, "xmss public key has an unknown type code"),
        TypeError::NotApproved => err!(
            Unsupported,
            "xmss public key is for an RFC 8391 parameter set SP 800-208 does not approve"
        ),
    })?;
    ensure!(
        public_key.len() == set.public_key_len(),
        MalformedEncoding,
        "xmss public key is malformed"
    );
    Ok(set)
}

fn rejected() -> ic_core::Error {
    err!(AuthenticationFailed, "signature did not verify")
}

/// What a public key says about itself, for a caller that has a policy on
/// parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parameters {
    /// The type code: RFC 8391 section 5.3 or 5.4, or SP 800-208 section 5.
    pub typecode: u32,
    /// XMSS^MT rather than XMSS.
    pub multi_tree: bool,
    /// The hash function.
    pub hash: Hash,
    /// The total tree height: the key has `2^height` one-time keys.
    pub height: u32,
    /// Layers of trees: 1 for XMSS.
    pub layers: u32,
}

impl Parameters {
    /// The length of every signature under this key.
    pub const fn signature_len(&self) -> usize {
        Set {
            hash: self.hash,
            h: self.height,
            d: self.layers,
            multi: self.multi_tree,
        }
        .signature_len()
    }
}

fn parameters_of(public_key: &[u8], multi: bool) -> Result<Parameters> {
    let set = parse_key(public_key, multi)?;
    Ok(Parameters {
        typecode: u32::from_be_bytes([public_key[0], public_key[1], public_key[2], public_key[3]]),
        multi_tree: multi,
        hash: set.hash,
        height: set.h,
        layers: set.d,
    })
}

/// Read the parameters from an XMSS public key without verifying anything.
pub fn parameters(public_key: &[u8]) -> Result<Parameters> {
    parameters_of(public_key, false)
}

/// Read the parameters from an XMSS^MT public key without verifying anything.
pub fn parameters_mt(public_key: &[u8]) -> Result<Parameters> {
    parameters_of(public_key, true)
}

/// Verify an XMSS signature: RFC 8391 algorithm 14.
///
/// `public_key` is `type || root || SEED` and `signature` is
/// `idx_sig || r || sig_ots || auth`, as RFC 8391 sections 4.1.7 and 4.1.8
/// lay them out.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    ic_core::module::operational()?;
    let set = parse_key(public_key, false)?;
    verify_with(&set, public_key, message, signature).ok_or_else(rejected)
}

/// Verify an XMSS^MT signature: RFC 8391 algorithm 17.
///
/// `public_key` is `type || root || SEED` and `signature` is
/// `idx_sig || r` followed by one WOTS+ signature and authentication path
/// per layer, bottom layer first, as RFC 8391 sections 4.2.2 and 4.2.3 lay
/// them out.
pub fn verify_mt(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    ic_core::module::operational()?;
    let set = parse_key(public_key, true)?;
    verify_with(&set, public_key, message, signature).ok_or_else(rejected)
}

/// RFC 9802 appendix B: the subject public key of a self-signed
/// XMSS-SHA2_10_256 certificate.
const SELF_TEST_KEY: &str = "\
              000000012bebbf6614de6f965b4d2a50007bad5c22b01379720214a95ffc96e09b788ed6be8c1c70\
              3cd8dd78b21a1447be1f0d74723f3676c2cb19ad29900b82de9b7fdf";
/// Its TBSCertificate, the message the certificate's signature covers.
const SELF_TEST_MESSAGE: &str = "\
              3082016fa0030201020214547e6470299e03c57aa55c78d127878c5435175d300a06082b06010505\
              0706223035310b3009060355040613024652310e300c06035504070c055061726973311630140603\
              55040a0c0d426f67757320584d5353204341301e170d3234303731303038323732345a170d333430\
              3730383038323732345a3035310b3009060355040613024652310e300c06035504070c0550617269\
              7331163014060355040a0c0d426f67757320584d53532043413053300a06082b0601050507062203\
              4500000000012bebbf6614de6f965b4d2a50007bad5c22b01379720214a95ffc96e09b788ed6be8c\
              1c703cd8dd78b21a1447be1f0d74723f3676c2cb19ad29900b82de9b7fdfa3633061301d0603551d\
              0e0416041462ce35a54777ff21872ebc2d27e78ef4356bcfd8301f0603551d2304183016801462ce\
              35a54777ff21872ebc2d27e78ef4356bcfd8300f0603551d130101ff040530030101ff300e060355\
              1d0f0101ff040403020106";
/// Its signature value.
const SELF_TEST_SIGNATURE: &str = "\
              00000000e588a8b873ad4d92f85c81c58a63576aa73b54aab6068ad9f1c20bc8271e4ba2cfe2da44\
              eae8f240a8b9549c49361224df74ade529ef4fda880d215d3b646327d084b5957a301837cd3417dd\
              ac9d9e48db74077984215af026cd21647b77334858679b2cb2856dccec314b2f51553a85e1ca0415\
              ce6e4739f5e9314541ed71c64f96f5ae646abd72d08c170299101d1434cae547e3f766969611d597\
              767683f184a5b6005e3e67977a32dcc8eb4c29467799d6da45e67b8c456db5296bfd98a2898d0c30\
              42f50b7c97c5b11de2da67a948a49e29f4603f4d1d48838238effacb1d8611a11594fbd5ee68f944\
              b93d5470f3be178dd72e852d5cd0a0c59952cc79e71c18d96e3d0f6c0551332835e202595f1fed78\
              0ac662f07dfe7396034cb442e300c2d7cbeb5110c40c64b837fe85d08e116da61677b11e01d91ef3\
              109cdd01bc38755e8f589e5b6c7b0a41085935a93a8319e07da1f5cfa31c4e07e1ad0395f2d38b79\
              33f85222531b1e329a613fc47c9ae8d5b528f18465d5c1fc4d1693889369cafa94a0954e23ae1e60\
              e0e8b4bfff1695710f3174bbbeb85aeb24958b952813cde3a965f7f56e9ba9a97a05ceabf05462d9\
              12f8a11a68dfaf158f8adf6727c9edbde181a68d9a84f39136d989748eef84dc5c031a08e4d7f072\
              fc6d8a013494e5ff08511b805fe707d89f25e41dc3f8e5d09c50cf6671f9ccf7c0a7d06601b717a0\
              5f6697a4ff62ac1ca0630d3028e990d559a448d80787024b3f6823a504dcb3d745f6dcb0ecc690a6\
              1ca1f87e84ba637e5a64147858f575c0f5e11dbd4957c0400807997f432ee225d8eda31ae378f178\
              af02495436598ed372a50b5232bd17a2cfe14721283dbab624d918f9447335ed29a418bced68cd4a\
              9a34cb1a2fb35fba739b18ee7aa8922565258104631c222bb8ba8121bcf99da8789875bced4ac6b7\
              6fc09124eb1df95de0e3784e05f6340f7b41544920a2306694f1dac16c3f5e109292a30c7ee88b26\
              111cd768c93179b3a4d5630068c3e3862d09924b2d637db803a44c60b42c12d50b9f1628ea882fbb\
              1c190b0f403d67e80bfac6e33944b2bd8a3f21ddaaeca38c48dd4c994386d748816be5b9bb599f1c\
              0f3f11f77c4b67a895c27ccb3b66b079a6556f6db0298a5e7bee3068f3dd412991f67971ae8d2170\
              781d5dd2f7cfe74238d18c52a6a6f6b138b12b2381e11f216d993f10ebb1a973b83e3199ccdd2bdf\
              5827db0b5a29998fb19fe93142d026db53b77e304195c3f00783bbb063b51648f2a6602f325d22a1\
              da764e3726530d957b2db9052f932bd4dfc1025bf7a5a24f115c80f4f0bdc7ea3cdb6fe2eb6c7fc3\
              58d931774b4df7cebbd6c864a301d5f9a48de8f0ee09062c0b3cac0a57d8e48179ea4abd5103884c\
              d04c0bc40c7e2de7df1b6762c0d19cadbbd3f075dd83aa70992c19783d262b476f24c160021e4b75\
              04911f081cb379a09bdbfb5d3fc7e3091f413e64bbad193d35e1a6f4690ba204374295c6c7e5f456\
              0e675b7834bb07f18fe7735b87d7dfc92d8d8c42768715854b23032034e11bf60c1e8453d91b4ed9\
              3143383b881284d82a38b1ce0fc707d4632d97891cb34499ebd4df3274be0d631122fdfa8ee20b56\
              12560c4616ad44102698dccfc995673e11c176fab812ea96f6d991acbf49b91c8e150553ac9e04d2\
              5bb887bf8150f702a4c09c180f45ac7a82cf46154240093289a5ea90a59968f9930c7bd67aa8e951\
              e2909eb9ed21dbd97ededc626b446b9f81c577398e1d7830dedc5380e0c3fafa946828919886ff86\
              04a9bd587c31371fdb9a29f3c1481020715ffc3513eb7b12e27d1ccc97fe8f5ca2ddf6d2a3b2ea51\
              b3efb11e790b0053f4f252755ad717c531a0544e2b282c4f6b7a273a2c04dab31d044ea44e945ca8\
              9170abc04b759fb36aa94e8a22e97ffdec53e76a6d320b8bab4ce77d72ec04621c1a451e338e37ae\
              6a2fc8fbf369ed1101f3f457e929d53b0c9c0cc4cbc3385c01e7d631c3d8ce24d7be719bc89613ca\
              5c5de49240af86a04bffa7553970fdac0ae187c7014bc34136c6c6338f4f254a8d7092ac7c95cc49\
              a9dcd66a6752a55b7f2fbb91e3bed628fc22d07266e80973a723c6a689380be5d0b3f140389c4d17\
              96111744efe39451914c5dfed9edc376a02d3bdc8db93115f67558742f57b42921296d5feb06710a\
              f4dbffc62f1673a7766bd05ba7215cfdf011e86f9bd0c9c9fe35764a4a639bba48acaf4f91679c5c\
              47d8e32d03125ef1cb5634756995ad68966ce74a9172fb9bbae89256fb9a5b5d3b9dd3c5c452421b\
              f94a4742dd7749da2bbdd7945f7bb864b906327cead136f695b857411b6e66312cee877a5c192fd8\
              954a169348f397253d24611ed06337ee3ac9a346c594a07e24cc7f728d149e3c33eccd9addb50890\
              9819958538ffffd21ebfa6c497132b3d47e95759d37d99016e534dc08297fb89d67cb7230e7d6e23\
              8853068f16ff400a1bcdd51e91013e773a5fc1573a7bc6d551d7e2ec89126b9d03e49dbb7d4e02bf\
              678d03ca9056f09a974b022d4c3189827697fe2fd50a3dea0d386c30755fae9153d74564dfba0b22\
              8044856d0e5c297f829e54a37a95be9679669d5ba2d62e47c6997d2b32dcf2b602916d63d4934560\
              c44271109efb902fe67571ce7870c1daffe147fe792b8e9a81bfdd02e378397117b32314119d298e\
              21a198b0ac035a6c9e6264ef4f03ca37a6ede478d50d9929f55c61e648cb970e5ef92cf6b6c77c0c\
              a4f71af767b55c03bfbf7ae24da29b5d5d5f51d0d6528f2a206808bbf09c050eefb3490c2a1d8ff9\
              03b7610971887de28ce4b8ac981bc38055a16bdd13a2294f9393d3d501313f7b390e3a576ceb5c6a\
              5f1bad97bd97231891050e2bb4b111eef858c708d0dea23eba548d3d63da91503a248d1918232ecf\
              308d5de3e70293fac8f8ea05e6eb0680904d15583d2698134bb0acdd902ed0e1eb7132835d2aa9b9\
              b524fce9ec18cac9a105593efaafed4e86b1fe40479b4277af9c2ba0e23efd51ab0277e8f13945aa\
              54b614d41420fc3681e604988aa0c08acfaef6b5dcb7eb2686d3cf1c38655404b1b50948f52d07ba\
              f8eb49bdd9b154eaacc20d201079c1cbe9dc2dff55504ff605027831336f157e245a662370b3b20c\
              1739ce1538c5ff601638607472c970d859b7807fdaf6673fd0babe1ba187da922da36c992957aacb\
              d18d66f12dc9566024564b199ff5658489867d4d8bf85b60ddaf2d66766c66d9c6f539256ce57b43\
              97645cc5201e3db5dc92b29cd81b1be0bc447b9c95c5534891b2a54616bf50afa544cc54783fed20\
              d82e0b413df1049ddf3c4ad78104ff8cb779f8518db72eac2c54e6fc43768ef9be8cb85cadc413af\
              b06e3bd182571ef55284caccd268f32d04ff270ae6a2fac0a997d66445185c6f9ec1642266db5602\
              c3a857fc871b5c43158e58fcf2000b4f6a4ba05cdaf2e51b824a6befdb63d77d931d2f2078371722\
              82cd6bc183610581990c2529d65f22bc06677d67";

const SELF_TEST_KEY_LEN: usize = 68;
const SELF_TEST_MESSAGE_LEN: usize = 371;
const SELF_TEST_SIGNATURE_LEN: usize = 2500;

type SelfTestCase = (
    [u8; SELF_TEST_KEY_LEN],
    [u8; SELF_TEST_MESSAGE_LEN],
    [u8; SELF_TEST_SIGNATURE_LEN],
);

fn self_test_case() -> Result<SelfTestCase> {
    let mut key = [0u8; SELF_TEST_KEY_LEN];
    let mut message = [0u8; SELF_TEST_MESSAGE_LEN];
    let mut signature = [0u8; SELF_TEST_SIGNATURE_LEN];
    ic_core::codec::hex_decode(SELF_TEST_KEY.as_bytes(), &mut key)?;
    ic_core::codec::hex_decode(SELF_TEST_MESSAGE.as_bytes(), &mut message)?;
    ic_core::codec::hex_decode(SELF_TEST_SIGNATURE.as_bytes(), &mut signature)?;
    Ok((key, message, signature))
}

/// A public key, message and signature that verify, for the documentation
/// example: RFC 9802 appendix B.
#[doc(hidden)]
pub fn example() -> SelfTestCase {
    self_test_case().expect("the embedded test case is well-formed hex")
}

impl SelfTest for Xmss {
    /// RFC 9802 appendix B verifies, and does not with one bit of the
    /// message changed.
    fn self_test() -> Result<()> {
        let (key, mut message, signature) = self_test_case()?;
        ensure!(
            verify(&key, &message, &signature).is_ok(),
            SelfTestFailed,
            "xmss: RFC 9802 appendix B did not verify"
        );
        message[0] ^= 1;
        ensure!(
            verify(&key, &message, &signature).is_err(),
            SelfTestFailed,
            "xmss: a changed message verified"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::ErrorKind;

    #[test]
    fn self_test_passes() {
        Xmss::self_test().unwrap();
    }

    /// SP 800-208 tables 10, 12, 14 and 16, as typed: type code, hash, n,
    /// len and h.
    #[test]
    fn xmss_sets_are_sp_800_208s_tables() {
        use Hash::*;
        let table: [(u32, Hash, usize, usize, u32); 12] = [
            (0x01, Sha256, 32, 67, 10),
            (0x02, Sha256, 32, 67, 16),
            (0x03, Sha256, 32, 67, 20),
            (0x0d, Sha256_192, 24, 51, 10),
            (0x0e, Sha256_192, 24, 51, 16),
            (0x0f, Sha256_192, 24, 51, 20),
            (0x10, Shake256_256, 32, 67, 10),
            (0x11, Shake256_256, 32, 67, 16),
            (0x12, Shake256_256, 32, 67, 20),
            (0x13, Shake256_192, 24, 51, 10),
            (0x14, Shake256_192, 24, 51, 16),
            (0x15, Shake256_192, 24, 51, 20),
        ];
        for (code, hash, n, len, h) in table {
            let set = Set::xmss(code).unwrap();
            assert_eq!(
                set,
                Set {
                    hash,
                    h,
                    d: 1,
                    multi: false
                },
                "{code:#x}"
            );
            assert_eq!((set.n(), set.len()), (n, len), "{code:#x}");
            // RFC 8391 section 4.1.8: 4 + n + (len + h) * n.
            assert_eq!(set.signature_len(), 4 + n + (len + h as usize) * n);
        }
        // RFC 8391 section 5.3's sizes for the SHA-256 sets, which SP
        // 800-208 adopts: 2500 bytes at h = 10.
        assert_eq!(Set::xmss(0x01).unwrap().signature_len(), 2500);
    }

    /// SP 800-208 tables 11, 13, 15 and 17, as typed: base type code and
    /// hash, then (h, d) in code order.
    #[test]
    fn xmssmt_sets_are_sp_800_208s_tables() {
        use Hash::*;
        let shapes = [
            (20, 2),
            (20, 4),
            (40, 2),
            (40, 4),
            (40, 8),
            (60, 3),
            (60, 6),
            (60, 12),
        ];
        for (base, hash) in [
            (0x01, Sha256),
            (0x21, Sha256_192),
            (0x29, Shake256_256),
            (0x31, Shake256_192),
        ] {
            for (i, (h, d)) in shapes.into_iter().enumerate() {
                let code = base + i as u32;
                let set = Set::xmssmt(code).unwrap();
                assert_eq!(
                    set,
                    Set {
                        hash,
                        h,
                        d,
                        multi: true
                    },
                    "{code:#x}"
                );
                // RFC 8391 section 4.2.3: ceil(h / 8) + n + (h + d * len) * n.
                let n = hash.output_len();
                assert_eq!(
                    set.signature_len(),
                    (h as usize).div_ceil(8) + n + (h as usize + d as usize * set.len()) * n
                );
            }
        }
        // RFC 8391 section 5.4's XMSSMT-SHA2_20/2_256: 4963 bytes.
        assert_eq!(Set::xmssmt(0x01).unwrap().signature_len(), 4963);
    }

    /// RFC 8391's sets that SP 800-208 section 5, footnote 5, does not
    /// approve are refused as such; codes nobody assigned are unknown.
    #[test]
    fn unapproved_and_unknown_codes_are_told_apart() {
        for code in 0x04..=0x0c {
            assert_eq!(Set::xmss(code), Err(TypeError::NotApproved), "{code:#x}");
        }
        for code in 0x09..=0x20 {
            assert_eq!(Set::xmssmt(code), Err(TypeError::NotApproved), "{code:#x}");
        }
        for code in [0, 0x16, 0x21, u32::MAX] {
            assert_eq!(Set::xmss(code), Err(TypeError::Unknown), "{code:#x}");
        }
        for code in [0, 0x39, 0x100, u32::MAX] {
            assert_eq!(Set::xmssmt(code), Err(TypeError::Unknown), "{code:#x}");
        }
    }

    /// RFC 8391 section 3.1.1's formulas give SP 800-208 table 9's len: 67
    /// for n = 32 and 51 for n = 24, with len_2 = 3 for both.
    #[test]
    fn len_follows_from_n() {
        let set32 = Set::xmss(0x01).unwrap();
        let set24 = Set::xmss(0x0d).unwrap();
        assert_eq!((set32.len1(), set32.len2(), set32.len()), (64, 3, 67));
        assert_eq!((set24.len1(), set24.len2(), set24.len()), (48, 3, 51));
    }

    /// SP 800-208 sections 5.2 and 5.4 write toByte(x, 4) for both 192-bit
    /// hashes; RFC 8391 section 5.1 and SP 800-208 section 5.3 write
    /// toByte(x, 32) for the 256-bit ones.
    #[test]
    fn the_prefix_width_is_sp_800_208s() {
        assert_eq!(Hash::Sha256.padding_len(), 32);
        assert_eq!(Hash::Shake256_256.padding_len(), 32);
        assert_eq!(Hash::Sha256_192.padding_len(), 4);
        assert_eq!(Hash::Shake256_192.padding_len(), 4);
    }

    /// RFC 8391 section 2.6's example: base_w(0x1234, 16, 4) is 1, 2, 3, 4.
    /// The checksum digits follow algorithm 5 for an all-zero digest, worked
    /// by hand: 64 digits of 0 sum to 64 * 15 = 960 = 0x3c0, shifted left by
    /// 4 to 0x3c00, whose top three nibbles are 3, 12, 0.
    #[test]
    fn digits_match_the_rfc() {
        let set = Set::xmss(0x01).unwrap();
        let mut m = [0u8; 32];
        m[0] = 0x12;
        m[1] = 0x34;
        let mut out = [0u8; MAX_LEN];
        digits(&set, &m, &mut out);
        assert_eq!(out[..4], [1, 2, 3, 4]);
        digits(&set, &[0u8; 32], &mut out);
        assert_eq!(out[64..67], [3, 12, 0]);
        // All 15s: a checksum of zero.
        digits(&set, &[0xff; 32], &mut out);
        assert_eq!(out[64..67], [0, 0, 0]);
        // n = 24: 48 zero digits give 720 = 0x2d0, then 0x2d00: 2, 13, 0.
        let set24 = Set::xmss(0x0d).unwrap();
        digits(&set24, &[0u8; 24], &mut out);
        assert_eq!(out[48..51], [2, 13, 0]);
    }

    #[test]
    fn a_public_key_reports_its_parameters() {
        let (key, _, _) = example();
        let p = parameters(&key).unwrap();
        assert_eq!(
            p,
            Parameters {
                typecode: 1,
                multi_tree: false,
                hash: Hash::Sha256,
                height: 10,
                layers: 1,
            }
        );
        assert_eq!(p.signature_len(), 2500);
        // The same bytes read as an XMSS^MT key: XMSSMT-SHA2_20/2_256.
        let p = parameters_mt(&key).unwrap();
        assert_eq!((p.height, p.layers, p.signature_len()), (20, 2, 4963));
    }

    #[test]
    fn a_bad_public_key_is_refused_as_what_it_is() {
        let (key, message, signature) = example();
        let kind = |k: &[u8]| verify(k, &message, &signature).unwrap_err().kind();
        assert_eq!(kind(&key[..67]), ErrorKind::MalformedEncoding);
        assert_eq!(kind(&key[..3]), ErrorKind::MalformedEncoding);
        assert_eq!(kind(&[]), ErrorKind::MalformedEncoding);
        let mut long = key.to_vec();
        long.push(0);
        assert_eq!(kind(&long), ErrorKind::MalformedEncoding);
        // An unknown code, and an RFC 8391 code SP 800-208 does not approve.
        for code in [0u8, 0x04, 0x07, 0x0a, 0x16, 0xff] {
            let mut k = key;
            k[3] = code;
            assert_eq!(kind(&k), ErrorKind::Unsupported, "{code:#x}");
        }
        // A SHA-256/192 code on a key of SHA-256's length.
        let mut k = key;
        k[3] = 0x0d;
        assert_eq!(kind(&k), ErrorKind::MalformedEncoding);
        // XMSS-SHAKE256_10_256: same lengths, a different hash.
        let mut k = key;
        k[3] = 0x10;
        assert_eq!(kind(&k), ErrorKind::AuthenticationFailed);
        // The XMSS key given to verify_mt is a well-formed XMSS^MT key whose
        // signatures are 4963 bytes long, so this one fails as a signature.
        assert_eq!(
            verify_mt(&key, &message, &signature).unwrap_err().kind(),
            ErrorKind::AuthenticationFailed
        );
    }

    /// An index past the last leaf is refused before it is used. No such
    /// signature could verify, so what this pins is that it is refused
    /// rather than computed with.
    #[test]
    fn an_index_past_the_tree_is_refused() {
        let (key, message, signature) = example();
        for index in [1024u32, 1 << 20, u32::MAX] {
            let mut bad = signature;
            bad[..4].copy_from_slice(&index.to_be_bytes());
            assert!(verify_with(&Set::xmss(1).unwrap(), &key, &message, &bad).is_none());
            assert_eq!(
                verify(&key, &message, &bad).unwrap_err().kind(),
                ErrorKind::AuthenticationFailed
            );
        }
    }

    #[test]
    fn a_wrong_length_signature_is_refused() {
        let (key, message, signature) = example();
        for len in [0, 1, 4, 36, 2499] {
            assert!(verify(&key, &message, &signature[..len]).is_err());
        }
        let mut long = signature.to_vec();
        long.push(0);
        assert!(verify(&key, &message, &long).is_err());
    }
}
