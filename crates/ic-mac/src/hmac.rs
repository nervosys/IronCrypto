//! FIPS 198-1 HMAC, generic over any digest.

use ic_core::traits::internal::Digest;

use ic_core::traits::internal::Mac;

use ic_core::traits::{Algorithm, SelfTest};
use ic_core::{ensure, Result, Zeroize};

use crate::scratch::Scratch;

/// The largest block size among supported digests.
///
/// SHA-512 uses 128 bytes; SHA3-224 has the widest rate at 144, so the padded
/// key buffers are sized for it.
const MAX_BLOCK_LEN: usize = 144;

/// HMAC over the digest `D`.
///
/// The key is processed per FIPS 198-1: hashed if longer than the block size,
/// zero-padded otherwise. The padded key, and the hash of a long key, are
/// zeroized before the constructor returns.
#[derive(Clone)]
pub struct Hmac<D: Digest> {
    inner: D,
    outer: D,
}

/// A digest that can name its HMAC instantiation in the ontology.
///
/// Rust cannot concatenate `&'static str` constants at compile time, so the
/// composed identifier (`"hmac-sha2-256"`) is declared explicitly per digest
/// rather than derived from [`Digest::ID`].
pub trait HmacDigest: Digest {
    /// Ontology identifier of the HMAC built on this digest.
    const HMAC_ID: &'static str;
    /// Display name of the HMAC built on this digest.
    const HMAC_NAME: &'static str;

    /// A faster whole-tag path for this digest, where it has one: `None`
    /// sends [`Mac::mac`] down the generic path, which gives the same tag.
    /// Not API.
    #[doc(hidden)]
    fn one_shot(key: &[u8], data: &[u8]) -> Option<Self::Output> {
        let _ = (key, data);
        None
    }

    /// A faster finish from the two keyed states, `inner` having absorbed
    /// the message, where this digest has one: `None` sends
    /// [`Mac::finalize`] down the generic path. Not API.
    #[doc(hidden)]
    fn finish(inner: &Self, outer: &Self) -> Option<Self::Output> {
        let _ = (inner, outer);
        None
    }

    /// [`Self::finish`], the tag written into `out`, `OUTPUT_LEN` bytes,
    /// rather than returned in an `Option`: `false`, having written nothing,
    /// sends the caller down the generic path. The default copies `finish`'s
    /// tag and wipes it. Not API.
    #[doc(hidden)]
    fn finish_into(inner: &Self, outer: &Self, out: &mut [u8]) -> bool {
        match Self::finish(inner, outer) {
            Some(mut tag) if out.len() == Self::OUTPUT_LEN => {
                out.copy_from_slice(tag.as_ref());
                tag.as_mut().zeroize();
                true
            }
            Some(mut tag) => {
                tag.as_mut().zeroize();
                false
            }
            None => false,
        }
    }
}

impl<D: HmacDigest> Algorithm for Hmac<D> {
    const ID: &'static str = D::HMAC_ID;
    const NAME: &'static str = D::HMAC_NAME;
}

impl<D: Digest> Hmac<D> {
    /// Absorb the inner and outer pads into the two fresh states.
    ///
    /// One buffer, built as the inner pad directly -- the zero-padded key
    /// XOR 0x36 -- and turned into the outer pad in place, since
    /// `k ^ 0x5c == (k ^ 0x36) ^ (0x36 ^ 0x5c)`. The wipe is volatile and
    /// byte by byte, which is what makes it stick and also what makes it
    /// cost: it covers the one block this digest used, not two buffers sized
    /// for the widest digest there is. For SHA-256 that is 64 bytes where it
    /// was 288, on every HMAC key setup -- and HKDF sets up a key per call.
    ///
    /// The states are absorbed into where they will live rather than built as
    /// locals and moved into the result: for SHA-384 on Cortex-M4 the locals,
    /// the result and a third state for a long key had shared one 4.4 KiB frame.
    fn absorb_pads(&mut self, key: &[u8]) {
        let mut pad = [0x36u8; MAX_BLOCK_LEN];
        let block = &mut pad[..D::BLOCK_LEN];
        if key.len() > D::BLOCK_LEN {
            xor_hashed_key::<D>(key, block);
        } else {
            xor_key(key, block);
        }

        self.inner.update(block);
        for p in block.iter_mut() {
            *p ^= 0x36 ^ 0x5c;
        }
        self.outer.update(block);

        block.zeroize();
    }
}

// # Where the frames go
//
// A SHA-512 state carries its 640-byte message schedule, so SHA-384 and
// SHA-512 states are about 860 bytes and an HMAC over either is 1.7 KiB.
// Inlined into a caller -- HKDF, say -- key setup and finalization each
// brought their own copies of those states into the caller's frame beside the
// caller's: one HMAC-SHA384 tag reached 11 KiB of stack on Cortex-M4. For
// those digests, key setup and finalization stay out of line, so their
// frames are used one after another instead of all at once.
//
// Not for the small states. SHA-256 gained nothing from it on Cortex-M4, and
// the call cost a short HMAC-SHA256 about 8% on x86-64. The test is a
// constant for each digest, so whichever branch is not taken compiles away.

/// Whether `D`'s state is large enough to keep HMAC's work out of line.
const fn large_state<D>() -> bool {
    core::mem::size_of::<D>() > 512
}

/// `Hmac` keyed with `key`.
#[inline(always)]
fn keyed<D: Digest>(key: &[u8]) -> Hmac<D> {
    let mut mac = Hmac {
        inner: D::new(),
        outer: D::new(),
    };
    mac.absorb_pads(key);
    mac
}

#[inline(never)]
fn keyed_out_of_line<D: Digest>(key: &[u8]) -> Hmac<D> {
    keyed(key)
}

/// `Hmac` keyed with `key` in `slot`, for [`Mac::new_in`]: two fresh
/// states, which hold no key, stored there, and the pads absorbed into them
/// where they lie. `new` returns [`keyed`]'s states by value, and the copy
/// that leaves is the padded key in the schedule of a SHA-384 or SHA-512
/// state (docs/CONSTANT_TIME.md, "Keyed in place").
#[inline(always)]
fn keyed_in<'a, D: Digest>(slot: &'a mut Option<Hmac<D>>, key: &[u8]) -> &'a mut Hmac<D> {
    let mac = slot.insert(Hmac {
        inner: D::new(),
        outer: D::new(),
    });
    if large_state::<D>() {
        absorb_pads_out_of_line(mac, key);
    } else {
        mac.absorb_pads(key);
    }
    mac
}

#[inline(never)]
fn absorb_pads_out_of_line<D: Digest>(mac: &mut Hmac<D>, key: &[u8]) {
    mac.absorb_pads(key)
}

/// `mac`'s states reset and keyed with `key` where they are, for
/// [`Mac::rekey`]: the assignments drop, so wipe, the old states.
#[inline(always)]
fn rekeyed<D: Digest>(mac: &mut Hmac<D>, key: &[u8]) {
    mac.inner = D::new();
    mac.outer = D::new();
    mac.absorb_pads(key);
}

#[inline(never)]
fn rekeyed_out_of_line<D: Digest>(mac: &mut Hmac<D>, key: &[u8]) {
    rekeyed(mac, key)
}

/// The tag: the outer hash over the inner one.
///
/// Through a reference, and each hash finished in place: the two states stay
/// where their owner keeps them, and are wiped when it drops them. This took
/// the `Hmac` by value, and finished each state by value, and the copies
/// those moves made -- the keyed states, the message in the inner state's
/// buffer, the inner digest in the outer's -- were left in dead frames with
/// no drop to wipe them, as was the unwiped inner digest
/// (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE residue").
#[inline(always)]
fn tag<D: Digest>(mac: &mut Hmac<D>) -> D::Output {
    let mut inner_digest = mac.inner.finalize_in_place();
    mac.outer.update(inner_digest.as_ref());
    inner_digest.as_mut().zeroize();
    mac.outer.finalize_in_place()
}

#[inline(never)]
fn tag_out_of_line<D: Digest>(mac: &mut Hmac<D>) -> D::Output {
    tag(mac)
}

/// The whole tag in one pass: the inner hash to completion, then the outer.
///
/// [`Mac::mac`] through `new`, `update` and `finalize` builds both keyed
/// states up front and carries them, as one `Hmac`, through a constructor, a
/// `Result` and a finalizer -- the outer state sitting idle the whole time.
/// A one-shot caller never needs the outer state until the inner digest
/// exists, so here each state is built where it is used and only one is alive
/// at a time. The same compressions in the same order, so the same tag; for a
/// 200-byte HMAC-SHA256 that was about a tenth of the time, on top of the
/// hashing. The pad is wiped as soon as the outer state has absorbed it.
#[inline(always)]
fn one_shot<D: Digest>(key: &[u8], data: &[u8]) -> D::Output {
    // Wiped as it drops, on this return and any other.
    let mut pad = Scratch::new([0x36u8; MAX_BLOCK_LEN]);
    let block = &mut pad[..D::BLOCK_LEN];
    if key.len() > D::BLOCK_LEN {
        xor_hashed_key::<D>(key, block);
    } else {
        xor_key(key, block);
    }

    let mut inner = D::new();
    inner.update(block);
    // The outer pad goes in before the message, not after the inner digest:
    // it does not depend on the message, and issued here its compression is
    // independent work the CPU overlaps with the inner hash's blocks instead
    // of a block of latency at the end.
    for p in block.iter_mut() {
        *p ^= 0x36 ^ 0x5c;
    }
    let mut outer = D::new();
    outer.update(block);

    inner.update(data);
    // Both states finished in place, and dropped (so wiped) here; the inner
    // digest wiped once the outer state has it.
    let mut inner_digest = inner.finalize_in_place();
    outer.update(inner_digest.as_ref());
    inner_digest.as_mut().zeroize();
    outer.finalize_in_place()
}

#[inline(never)]
fn one_shot_out_of_line<D: Digest>(key: &[u8], data: &[u8]) -> D::Output {
    one_shot::<D>(key, data)
}

/// XOR `key` into `block`.
///
/// Out of line so that it compiles for a key of any length. Inlined where the
/// key's length is a constant -- HKDF's PRK is `HashLen` bytes -- LLVM built
/// the XOR from the key's bytes one at a time, through a copy of its first
/// eight bytes in the caller's frame, which nothing wiped (docs/
/// CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE residue").
#[inline(never)]
fn xor_key(key: &[u8], block: &mut [u8]) {
    for (p, k) in block.iter_mut().zip(key) {
        *p ^= k;
    }
}

/// XOR `D(key)` into `block`, for a key longer than one block.
///
/// Out of line so that the third digest state it needs is on the stack only
/// while it runs, not for the whole of key setup.
#[inline(never)]
fn xor_hashed_key<D: Digest>(key: &[u8], block: &mut [u8]) {
    let mut hashed = D::digest(key);
    for (p, k) in block.iter_mut().zip(hashed.as_ref()) {
        *p ^= k;
    }
    // Key-equivalent: HMAC under the hash is HMAC under the key.
    hashed.as_mut().zeroize();
}

impl<D: HmacDigest> Mac for Hmac<D> {
    type Tag = D::Output;
    const TAG_LEN: usize = D::OUTPUT_LEN;

    fn new(key: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(
            D::BLOCK_LEN <= MAX_BLOCK_LEN,
            InvalidParameter,
            "digest block exceeds hmac buffer"
        );
        if large_state::<D>() {
            Ok(keyed_out_of_line(key))
        } else {
            Ok(keyed(key))
        }
    }

    /// Keyed where `self` lies. `new` returns its keyed states by value, and
    /// for the large states that is a copy out of key setup's frame, which
    /// keeps the states, the padded key among them in the schedule: nothing
    /// drops a copy a move leaves (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and
    /// HPKE residue").
    fn rekey(&mut self, key: &[u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(
            D::BLOCK_LEN <= MAX_BLOCK_LEN,
            InvalidParameter,
            "digest block exceeds hmac buffer"
        );
        if large_state::<D>() {
            rekeyed_out_of_line(self, key);
        } else {
            rekeyed(self, key);
        }
        Ok(())
    }

    /// Keyed where `slot` lies: two fresh states are stored there and the
    /// pads absorbed into them in place (`keyed_in`).
    fn new_in<'a>(slot: &'a mut Option<Self>, key: &[u8]) -> Result<&'a mut Self> {
        ic_core::module::operational()?;
        ensure!(
            D::BLOCK_LEN <= MAX_BLOCK_LEN,
            InvalidParameter,
            "digest block exceeds hmac buffer"
        );
        Ok(keyed_in(slot, key))
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// The tag into `out`. On SHA-NI, HMAC-SHA256's finish writes it there
    /// directly; it returned it in an `Option`, by value, and with `std`
    /// HKDF-SHA256 left eighteen windows of its last block of output in the
    /// frames that passed it on (docs/CONSTANT_TIME.md, "Keyed in place").
    fn finalize_into(&mut self, out: &mut [u8]) {
        if D::finish_into(&self.inner, &self.outer, out) {
            return;
        }
        let mut tag = if large_state::<D>() {
            tag_out_of_line(self)
        } else {
            tag(self)
        };
        let n = out.len().min(D::OUTPUT_LEN);
        out[..n].copy_from_slice(&tag.as_ref()[..n]);
        tag.as_mut().zeroize();
    }

    fn finalize(mut self) -> Self::Tag {
        // `self` is dropped on return, which wipes both states.
        self.finalize_in_place()
    }

    fn finalize_in_place(&mut self) -> Self::Tag {
        if let Some(tag) = D::finish(&self.inner, &self.outer) {
            return tag;
        }
        if large_state::<D>() {
            tag_out_of_line(self)
        } else {
            tag(self)
        }
    }

    fn mac(key: &[u8], data: &[u8]) -> Result<Self::Tag> {
        ic_core::module::operational()?;
        if let Some(tag) = D::one_shot(key, data) {
            return Ok(tag);
        }
        ensure!(
            D::BLOCK_LEN <= MAX_BLOCK_LEN,
            InvalidParameter,
            "digest block exceeds hmac buffer"
        );
        if large_state::<D>() {
            Ok(one_shot_out_of_line::<D>(key, data))
        } else {
            Ok(one_shot::<D>(key, data))
        }
    }
}

macro_rules! hmac_alias {
    (
        $name:ident, $digest:ty, $id:literal, $disp:literal, $taglen:literal,
        $kat_key:expr, $kat_msg:expr, $kat_tag:literal
        $(, one_shot = $fast:path, finish = $finish:path, finish_into = $finish_into:path)?
    ) => {
        #[doc = concat!($disp, ".")]
        pub type $name = Hmac<$digest>;

        impl HmacDigest for $digest {
            const HMAC_ID: &'static str = $id;
            const HMAC_NAME: &'static str = $disp;
            $(
                fn one_shot(key: &[u8], data: &[u8]) -> Option<Self::Output> {
                    $fast(key, data)
                }

                fn finish(inner: &Self, outer: &Self) -> Option<Self::Output> {
                    $finish(inner, outer)
                }

                fn finish_into(inner: &Self, outer: &Self, out: &mut [u8]) -> bool {
                    $finish_into(inner, outer, out)
                }
            )?
        }

        impl SelfTest for Hmac<$digest> {
            fn self_test() -> Result<()> {
                let mut key = [0u8; $kat_key.len() / 2];
                ic_core::codec::hex_decode($kat_key.as_bytes(), &mut key)?;
                let tag = <Self as Mac>::mac(&key, $kat_msg)?;
                let mut want = [0u8; $taglen];
                ic_core::codec::hex_decode($kat_tag.as_bytes(), &mut want)?;
                ensure!(
                    ic_core::ct::verify(&want, tag.as_ref()),
                    SelfTestFailed,
                    $id
                );
                Ok(())
            }
        }
    };
}

/// The RFC 4231 test-case-1 key: twenty `0x0b` bytes.
const KAT_KEY: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";

// Known-answer vectors, all over the RFC 4231 test-case-1 input
// (a 20-byte 0x0b key over "Hi There"):
//
// * SHA-256 / SHA-384 / SHA-512 tags are RFC 4231 test case 1.
// * SHA-224 is RFC 4231 test case 1 as well.
// * SHA-512/256 and the SHA-3 tags are the corresponding NIST HMAC sample
//   values for the same input.
// * SHA-512/224 is not over that input: its key, message and tag are Project
//   Wycheproof's `hmac_sha512_224_test.json` (C2SP/wycheproof 12fd3aaf33eb,
//   pinned by SHA-256 in scripts/gen_wycheproof_vectors.py), tcId 4, a valid
//   case with the full 28-byte tag. The whole file is also run in
//   `ironcrypto`'s tests. Recorded in docs/FIPS.md.
hmac_alias!(
    HmacSha224,
    ic_hash::Sha224,
    "hmac-sha2-224",
    "HMAC-SHA-224",
    28,
    KAT_KEY,
    b"Hi There",
    "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22"
);
hmac_alias!(
    HmacSha256,
    ic_hash::Sha256,
    "hmac-sha2-256",
    "HMAC-SHA-256",
    32,
    KAT_KEY,
    b"Hi There",
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    one_shot = ic_hash::hmac_sha256_one_shot,
    finish = ic_hash::hmac_sha256_finish,
    finish_into = ic_hash::hmac_sha256_finish_into
);
impl Hmac<ic_hash::Sha256> {
    /// PBKDF2's iterations after the first under this key: `rounds` times,
    /// `U = HMAC(key, U)` and `acc ^= U`, on SHA-NI, or `false`, having
    /// changed nothing, where the CPU has none. Not API: `ic_kdf::pbkdf2`
    /// calls it. See `ic_hash::pbkdf2_hmac_sha256_iterate`.
    #[doc(hidden)]
    #[must_use]
    pub fn pbkdf2_iterate(&self, u: &mut [u8; 32], acc: &mut [u8; 32], rounds: u32) -> bool {
        ic_hash::pbkdf2_hmac_sha256_iterate(&self.inner, &self.outer, u, acc, rounds)
    }
}

hmac_alias!(
    HmacSha384,
    ic_hash::Sha384,
    "hmac-sha2-384",
    "HMAC-SHA-384",
    48,
    KAT_KEY,
    b"Hi There",
    "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
    one_shot = ic_hash::hmac_sha384_one_shot,
    finish = ic_hash::hmac_sha384_finish,
    finish_into = ic_hash::hmac_sha384_finish_into
);
hmac_alias!(
    HmacSha512,
    ic_hash::Sha512,
    "hmac-sha2-512",
    "HMAC-SHA-512",
    64,
    KAT_KEY,
    b"Hi There",
    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
    one_shot = ic_hash::hmac_sha512_one_shot,
    finish = ic_hash::hmac_sha512_finish,
    finish_into = ic_hash::hmac_sha512_finish_into
);
hmac_alias!(
    HmacSha512_224,
    ic_hash::Sha512_224,
    "hmac-sha2-512-224",
    "HMAC-SHA-512/224",
    28,
    "2297d78cc45faf9b885b36ac80205cc08e1b730f264f23f4edbbb406",
    &[0x32, 0x9f],
    "ed41089eb265e7b3c265c13426cefd0b934dfd05b3a8b0cd6962539e",
    one_shot = ic_hash::hmac_sha512_224_one_shot,
    finish = ic_hash::hmac_sha512_224_finish,
    finish_into = ic_hash::hmac_sha512_224_finish_into
);
hmac_alias!(
    HmacSha512_256,
    ic_hash::Sha512_256,
    "hmac-sha2-512-256",
    "HMAC-SHA-512/256",
    32,
    KAT_KEY,
    b"Hi There",
    "9f9126c3d9c3c330d760425ca8a217e31feae31bfe70196ff81642b868402eab",
    one_shot = ic_hash::hmac_sha512_256_one_shot,
    finish = ic_hash::hmac_sha512_256_finish,
    finish_into = ic_hash::hmac_sha512_256_finish_into
);
hmac_alias!(
    HmacSha3_256,
    ic_hash::Sha3_256,
    "hmac-sha3-256",
    "HMAC-SHA3-256",
    32,
    KAT_KEY,
    b"Hi There",
    "ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb"
);
hmac_alias!(
    HmacSha3_512,
    ic_hash::Sha3_512,
    "hmac-sha3-512",
    "HMAC-SHA3-512",
    64,
    KAT_KEY,
    b"Hi There",
    "eb3fbd4b2eaab8f5c504bd3a41465aacec15770a7cabac531e482f860b5ec7ba47ccb2c6f2afce8f88d22b6dc61380f23a668fd3888bb80537c0a0b86407689e"
);

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::codec::hex;
    use std::vec::Vec;

    /// The generic one-pass HMAC wipes its pad when it returns. The pad is
    /// observed at its drop by `scratch`'s probe: with the wipe deleted from
    /// `Scratch`'s `Drop`, the key pad is still in it and `dirty` is 1.
    #[test]
    fn the_generic_one_pass_hmac_wipes_its_pad() {
        use crate::scratch::probe;
        probe::reset();
        let _ = one_shot::<ic_hash::Sha256>(b"key", b"message");
        assert_eq!(probe::snapshot(), (1, 0), "one-pass HMAC: pad");
    }

    /// `rekey` and `finalize_in_place`, which key and finish where the
    /// instance lies, give the tags `new`, `finalize` and the one-shot `mac`
    /// do: over an instance keyed with another key and fed another message
    /// first, for an empty key, a short one and one longer than every block
    /// (hashed first), on the small-state and the large-state paths. A
    /// property test, the one-shot path the reference; `rfc4231_case_1` and
    /// the self-tests pin that path to RFC 4231.
    #[test]
    fn rekey_and_finalize_in_place_agree_with_new_and_finalize() {
        fn check<D: HmacDigest>() {
            let long = [0xaau8; 200];
            let keys: [&[u8]; 3] = [b"", &[0x0b; 20], &long];
            let msgs: [&[u8]; 3] = [b"", b"Hi There", &[0xdd; 300]];
            for key in keys {
                for msg in msgs {
                    let want = Hmac::<D>::mac(key, msg).unwrap();
                    let mut by_value = Hmac::<D>::new(key).unwrap();
                    by_value.update(msg);
                    assert_eq!(
                        by_value.finalize().as_ref(),
                        want.as_ref(),
                        "{}",
                        D::HMAC_ID
                    );

                    let mut m = Hmac::<D>::new(b"another key").unwrap();
                    m.update(b"absorbed before the rekey");
                    m.rekey(key).unwrap();
                    m.update(msg);
                    let got = m.finalize_in_place();
                    assert_eq!(got.as_ref(), want.as_ref(), "{}", D::HMAC_ID);
                }
            }
        }
        check::<ic_hash::Sha224>();
        check::<ic_hash::Sha256>();
        check::<ic_hash::Sha384>();
        check::<ic_hash::Sha512>();
        check::<ic_hash::Sha512_224>();
        check::<ic_hash::Sha3_256>();
    }

    #[test]
    fn rfc4231_case_1() {
        let key = [0x0bu8; 20];
        assert_eq!(
            hex(HmacSha256::mac(&key, b"Hi There").unwrap().as_ref()),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(HmacSha512::mac(&key, b"Hi There").unwrap().as_ref()),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
    }

    /// RFC 4231 section 4.2 (case 1), 4.3 (case 2) and 4.7 (case 6, a 131-byte
    /// key, hashed first) for HMAC-SHA-224. Case 6 is the one that separates
    /// a block size of 64 from a wrong one: 131 bytes exceeds it.
    #[test]
    fn rfc4231_sha224() {
        assert_eq!(
            hex(HmacSha224::mac(&[0x0bu8; 20], b"Hi There")
                .unwrap()
                .as_ref()),
            "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22"
        );
        assert_eq!(
            hex(HmacSha224::mac(b"Jefe", b"what do ya want for nothing?")
                .unwrap()
                .as_ref()),
            "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44"
        );
        assert_eq!(
            hex(HmacSha224::mac(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .unwrap()
            .as_ref()),
            "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e"
        );
    }

    /// HMAC-SHA-512/224 over the RFC 4231 case 6 input (the 131-byte key is
    /// longer than SHA-512/224's 128-byte block). No RFC publishes this tag;
    /// it is OpenSSL 3.5.9's, which shares no code with this crate.
    #[test]
    fn sha512_224_oversized_key() {
        assert_eq!(
            hex(HmacSha512_224::mac(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .unwrap()
            .as_ref()),
            "29bef8ce88b54d4226c3c7718ea9e32ace2429026f089e38cea9aeda"
        );
    }

    #[test]
    fn rfc4231_case_2_short_key() {
        assert_eq!(
            hex(HmacSha256::mac(b"Jefe", b"what do ya want for nothing?")
                .unwrap()
                .as_ref()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    /// Case 3 uses a key and message that both exceed one block.
    #[test]
    fn rfc4231_case_3_long_data() {
        let key = [0xaau8; 20];
        let data = [0xddu8; 50];
        assert_eq!(
            hex(HmacSha256::mac(&key, &data).unwrap().as_ref()),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
    }

    /// Case 6: a 131-byte key, longer than the SHA-256 block, so it is hashed
    /// down first.
    #[test]
    fn rfc4231_case_6_oversized_key() {
        let key = [0xaau8; 131];
        assert_eq!(
            hex(HmacSha256::mac(
                &key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .unwrap()
            .as_ref()),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    /// Case 6 again, for SHA-384 and SHA-512: 131 bytes is also longer than
    /// their 128-byte block. These are the digests whose key setup runs out of
    /// line, so this is what checks the long-key path there. RFC 4231 section
    /// 4.7; both tags also checked against Python's `hmac` module.
    #[test]
    fn rfc4231_case_6_oversized_key_sha2_512_family() {
        let key = [0xaau8; 131];
        let msg = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex(HmacSha384::mac(&key, msg).unwrap().as_ref()),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
        );
        assert_eq!(
            hex(HmacSha512::mac(&key, msg).unwrap().as_ref()),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        );
    }

    #[test]
    fn empty_key_and_message() {
        assert_eq!(
            hex(HmacSha256::mac(b"", b"").unwrap().as_ref()),
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: Vec<u8> = (0..200u8).collect();
        for split in [0usize, 1, 63, 64, 128, 200] {
            let mut m = HmacSha256::new(b"k").unwrap();
            m.update(&data[..split]);
            m.update(&data[split..]);
            assert_eq!(m.finalize(), HmacSha256::mac(b"k", &data).unwrap());
        }
    }

    /// `mac` has its own one-pass path; it must give the tag that `new`,
    /// `update` and `finalize` give, for every digest, for keys shorter than,
    /// equal to and longer than the block (the last are hashed first), and for
    /// messages either side of a block boundary. The RFC 4231 cases above go
    /// through `mac` and pin it to published values; this pins the two paths
    /// to each other everywhere else.
    #[test]
    fn the_one_shot_path_matches_the_streaming_one() {
        fn check<D: HmacDigest>() {
            let block = D::BLOCK_LEN;
            for key_len in [0, 1, 20, block - 1, block, block + 1, 2 * block + 3] {
                let key: Vec<u8> = (0..key_len).map(|i| (i * 13 + 5) as u8).collect();
                for len in [0, 1, 55, 56, 63, 64, 65, 111, 112, 128, 200] {
                    let data: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
                    let mut m = Hmac::<D>::new(&key).unwrap();
                    m.update(&data);
                    let want = m.finalize();
                    let got = Hmac::<D>::mac(&key, &data).unwrap();
                    assert_eq!(
                        got.as_ref(),
                        want.as_ref(),
                        "{} key {key_len} msg {len}",
                        D::ID
                    );
                }
            }
        }
        check::<ic_hash::Sha224>();
        check::<ic_hash::Sha256>();
        check::<ic_hash::Sha384>();
        check::<ic_hash::Sha512>();
        check::<ic_hash::Sha512_224>();
        check::<ic_hash::Sha512_256>();
        check::<ic_hash::Sha3_256>();
        check::<ic_hash::Sha3_512>();
    }

    #[test]
    fn verify_rejects_wrong_tag_and_length() {
        let tag = HmacSha256::mac(b"k", b"m").unwrap();
        <HmacSha256 as ic_core::traits::Mac>::verify(b"k", b"m", tag.as_ref()).unwrap();
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(<HmacSha256 as ic_core::traits::Mac>::verify(b"k", b"m", bad.as_ref()).is_err());
        assert!(
            <HmacSha256 as ic_core::traits::Mac>::verify(b"k", b"m", &tag.as_ref()[..31]).is_err()
        );
    }

    /// Keyed in place and finished in place, every HMAC gives the tag `new`
    /// and `finalize` give, for keys shorter than, equal to and longer than
    /// the block (hashed first), and `finalize_into` writes its prefix into a
    /// shorter buffer. The RFC 4231 vectors above pin `new`; this pins the
    /// in-place paths to it.
    #[test]
    fn keyed_in_place_matches_new() {
        fn check<M: Mac>(block: usize) {
            use ic_core::traits::Mac as Public;
            for key_len in [0, 20, block, block + 1, 3 * block] {
                let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 3) as u8).collect();
                let msg: Vec<u8> = (0..300).map(|i| (i * 13) as u8).collect();
                let mut m = <M as Public>::new(&key).unwrap();
                Public::update(&mut m, &msg);
                let want = Public::finalize(m).unwrap();

                let mut slot = None;
                let m = <M as Public>::new_in(&mut slot, &key).unwrap();
                Public::update(m, &msg);
                let got = Public::finalize_in_place(m).unwrap();
                assert_eq!(got.as_ref(), want.as_ref(), "key of {key_len} bytes");

                let mut slot = None;
                let m = <M as Mac>::new_in(&mut slot, &key).unwrap();
                Public::update(m, &msg);
                let mut short = [0u8; 10];
                Mac::finalize_into(m, &mut short);
                assert_eq!(&short[..], &want.as_ref()[..10], "prefix, key of {key_len}");
            }
        }
        check::<HmacSha224>(64);
        check::<HmacSha256>(64);
        check::<HmacSha384>(128);
        check::<HmacSha512>(128);
        check::<HmacSha512_224>(128);
        check::<HmacSha512_256>(128);
        check::<HmacSha3_256>(136);
        check::<HmacSha3_512>(72);
    }

    #[test]
    fn self_tests_pass() {
        HmacSha224::self_test().unwrap();
        HmacSha256::self_test().unwrap();
        HmacSha384::self_test().unwrap();
        HmacSha512::self_test().unwrap();
        HmacSha512_224::self_test().unwrap();
        HmacSha512_256::self_test().unwrap();
        HmacSha3_256::self_test().unwrap();
        HmacSha3_512::self_test().unwrap();
    }
}
