//! The algorithm contracts every IronCrypto primitive implements.
//!
//! Two properties make these traits agent-friendly:
//!
//! 1. **Self-describing.** Every implementation carries an [`Algorithm::ID`]
//!    that resolves to an entry in the ontology, so a value at runtime can be
//!    traced back to its full machine-readable specification.
//! 2. **Total.** Nothing panics on bad input; sizes are surfaced as associated
//!    constants *and* as ontology metadata, so an agent can validate a call
//!    before making it.

use crate::Result;

/// Links a concrete implementation to its ontology entry.
///
/// `ID` is the stable ontology identifier (for example `"sha2-256"`), and is
/// the join key between runtime types and the machine-readable catalog exposed
/// by `ic-ontology`.
pub trait Algorithm {
    /// Stable ontology identifier for this algorithm.
    const ID: &'static str;
    /// Human-facing display name (for example `"SHA-256"`).
    const NAME: &'static str;
}

/// A cryptographic hash function with a fixed-length output.
///
/// Producing output can fail: [`Digest::finalize`] and [`Digest::digest`]
/// refuse with [`ErrorKind::ModuleErrorState`](crate::ErrorKind) once the
/// module is in its error state, and, in a build with
/// `--cfg ic_approved_only`, before `ic_fips::initialize` has passed the
/// self-tests. Making a hasher and absorbing input produce nothing, and do not
/// refuse.
///
/// Implemented for every type that implements [`internal::Digest`], which is
/// how the hash functions are written.
pub trait Digest: Algorithm + Clone + Default {
    /// The fixed-size output buffer type, e.g. `[u8; 32]`.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// Output length in bytes.
    const OUTPUT_LEN: usize;
    /// Internal block (rate) length in bytes — required by HMAC and KMAC.
    const BLOCK_LEN: usize;

    /// Create a fresh, empty hasher.
    fn new() -> Self;

    /// Absorb more input. May be called any number of times.
    fn update(&mut self, data: &[u8]);

    /// Consume the hasher and produce the digest.
    fn finalize(self) -> Result<Self::Output>;

    /// One-shot convenience: hash `data` in a single call.
    fn digest(data: &[u8]) -> Result<Self::Output> {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// An extendable-output function (XOF) such as SHAKE128 / SHAKE256.
///
/// [`Xof::finalize_xof`] refuses as [`Digest::finalize`] does.
pub trait Xof: Algorithm + Clone + Default {
    /// Rate in bytes.
    const BLOCK_LEN: usize;

    /// Absorb more input.
    fn update(&mut self, data: &[u8]);

    /// Squeeze `out.len()` bytes of output, consuming the state.
    fn finalize_xof(self, out: &mut [u8]) -> Result<()>;
}

impl<T: internal::Digest> Digest for T {
    type Output = <T as internal::Digest>::Output;
    const OUTPUT_LEN: usize = <T as internal::Digest>::OUTPUT_LEN;
    const BLOCK_LEN: usize = <T as internal::Digest>::BLOCK_LEN;

    fn new() -> Self {
        <T as internal::Digest>::new()
    }

    fn update(&mut self, data: &[u8]) {
        <T as internal::Digest>::update(self, data)
    }

    fn finalize(self) -> Result<Self::Output> {
        crate::module::operational()?;
        Ok(<T as internal::Digest>::finalize(self))
    }

    /// The implementation's own one-shot path, which may be faster than
    /// `new`, `update` and `finalize`, behind the same refusal.
    fn digest(data: &[u8]) -> Result<Self::Output> {
        crate::module::operational()?;
        Ok(<T as internal::Digest>::digest(data))
    }
}

impl<T: internal::Xof> Xof for T {
    const BLOCK_LEN: usize = <T as internal::Xof>::BLOCK_LEN;

    fn update(&mut self, data: &[u8]) {
        <T as internal::Xof>::update(self, data)
    }

    fn finalize_xof(self, out: &mut [u8]) -> Result<()> {
        crate::module::operational()?;
        <T as internal::Xof>::finalize_xof(self, out);
        Ok(())
    }
}

/// The hash functions and MACs as the rest of this library calls them,
/// without the refusal on output. **Not API**, and not covered by semver.
///
/// A FIPS module has to refuse its services once it has failed; it does not
/// have to refuse each step inside one. HMAC, HKDF, the DRBGs, ECDSA, RSA,
/// ML-KEM, ML-DSA, SLH-DSA, LMS and the rest each refuse at their own entry,
/// and then hash on the way to their answer through these traits, without a
/// second check per block. Everything outside the module reaches a hash
/// through [`Digest`] and [`Xof`], which refuse.
///
/// Nothing stops another crate from naming this module. A caller who does has
/// stepped inside the boundary on purpose, and gets a hash that does not
/// refuse.
#[doc(hidden)]
pub mod internal {
    use super::Algorithm;

    /// [`super::Digest`], without the refusal.
    pub trait Digest: Algorithm + Clone + Default {
        /// The fixed-size output buffer type.
        type Output: AsRef<[u8]> + AsMut<[u8]> + Copy;
        /// Output length in bytes.
        const OUTPUT_LEN: usize;
        /// Internal block (rate) length in bytes.
        const BLOCK_LEN: usize;

        /// Create a fresh, empty hasher.
        fn new() -> Self {
            Self::default()
        }

        /// Absorb more input.
        fn update(&mut self, data: &[u8]);

        /// Consume the hasher and produce the digest.
        fn finalize(self) -> Self::Output;

        /// Produce the digest without moving the hasher.
        ///
        /// The hasher is spent afterwards: drop it, which wipes it, and do
        /// not absorb into it again. A state moved into [`Self::finalize`]
        /// can be copied on the way, and the copy left behind is dropped by
        /// nothing, so a keyed state -- HMAC's two -- is finished through
        /// this instead (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE
        /// residue"). SHA-2 and SHA-3 finish in place; the default finishes
        /// a clone, which gives the same digest.
        fn finalize_in_place(&mut self) -> Self::Output {
            self.clone().finalize()
        }

        /// Hash `data` in a single call.
        fn digest(data: &[u8]) -> Self::Output {
            let mut h = Self::new();
            h.update(data);
            h.finalize()
        }
    }

    /// [`super::Mac`], without the refusal in `finalize`. `new` still
    /// refuses, as every implementation's does.
    pub trait Mac: Algorithm + Clone {
        /// The fixed-size tag type.
        type Tag: AsRef<[u8]> + AsMut<[u8]> + Copy;
        /// Tag length in bytes.
        const TAG_LEN: usize;

        /// Create a MAC instance from a key.
        fn new(key: &[u8]) -> crate::Result<Self>
        where
            Self: Sized;

        /// Absorb more input.
        fn update(&mut self, data: &[u8]);

        /// Consume the instance and produce the tag.
        fn finalize(self) -> Self::Tag;

        /// Produce the tag without moving the instance, as
        /// [`Digest::finalize_in_place`] does for a hash: the instance is
        /// spent afterwards, and wiped when it drops. HMAC finishes in place;
        /// the default finishes a clone, which gives the same tag.
        fn finalize_in_place(&mut self) -> Self::Tag {
            self.clone().finalize()
        }

        /// Key a new instance with `key` in `slot`, in place, and return it.
        ///
        /// [`Self::new`] returns its keyed state by value, and the copy that
        /// return makes stays in the frame that built it, where nothing
        /// wipes it: for HMAC over SHA-384 or SHA-512, whose states carry the
        /// last block's schedule, that copy holds the key XOR the pads
        /// (docs/CONSTANT_TIME.md, "Keyed in place"). Here the state is
        /// built where `slot` lies, which the caller owns and drops. Any
        /// value already in `slot` is dropped, so wiped, first. Refuses as
        /// `new` does, and then leaves `slot` as it was. HMAC keys in place;
        /// the default stores `new`'s result, which gives the same instance.
        fn new_in<'a>(slot: &'a mut Option<Self>, key: &[u8]) -> crate::Result<&'a mut Self>
        where
            Self: Sized,
        {
            Ok(slot.insert(Self::new(key)?))
        }

        /// [`Self::finalize_in_place`], the tag written into `out` rather
        /// than returned: `out.len()` bytes of it, `TAG_LEN` or fewer, and
        /// no copy of the whole tag left in a frame on the way. The instance
        /// is spent afterwards. The default copies the returned tag and
        /// wipes it.
        fn finalize_into(&mut self, out: &mut [u8]) {
            let mut tag = self.finalize_in_place();
            let n = out.len().min(Self::TAG_LEN);
            out[..n].copy_from_slice(&tag.as_ref()[..n]);
            crate::Zeroize::zeroize(tag.as_mut());
        }

        /// Key this instance afresh with `key`, in place: what
        /// `*self = Self::new(key)?` gives, without the copy of the new keyed
        /// state that returning it by value leaves in the frame that built
        /// it. The old state is wiped as it is replaced. HMAC keys in place;
        /// the default assigns a new instance. Refuses as `new` does, and
        /// leaves `self` as it was if it refuses.
        fn rekey(&mut self, key: &[u8]) -> crate::Result<()>
        where
            Self: Sized,
        {
            *self = Self::new(key)?;
            Ok(())
        }

        /// One-shot authentication.
        fn mac(key: &[u8], data: &[u8]) -> crate::Result<Self::Tag>
        where
            Self: Sized,
        {
            let mut m = Self::new(key)?;
            m.update(data);
            Ok(m.finalize())
        }
    }

    /// [`super::Xof`], without the refusal.
    pub trait Xof: Algorithm + Clone + Default {
        /// Rate in bytes.
        const BLOCK_LEN: usize;

        /// Absorb more input.
        fn update(&mut self, data: &[u8]);

        /// Squeeze `out.len()` bytes of output, consuming the state.
        fn finalize_xof(self, out: &mut [u8]);
    }
}

/// A keyed message authentication code.
///
/// [`Mac::new`] and [`Mac::finalize`] refuse with
/// [`ErrorKind::ModuleErrorState`](crate::ErrorKind) once the module is in its
/// error state, so a MAC keyed before the failure produces no tag after it.
///
/// Implemented for every type that implements [`internal::Mac`].
pub trait Mac: Algorithm + Clone {
    /// The fixed-size tag type.
    type Tag: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// Tag length in bytes.
    const TAG_LEN: usize;

    /// Create a MAC instance from a key of any length the algorithm accepts.
    fn new(key: &[u8]) -> Result<Self>
    where
        Self: Sized;

    /// Absorb more input.
    fn update(&mut self, data: &[u8]);

    /// Consume the instance and produce the tag.
    fn finalize(self) -> Result<Self::Tag>;

    /// Key a new instance with `key` in `slot`, in place, and return it.
    ///
    /// [`Mac::new`] returns the keyed state by value, and the copy that
    /// return makes is left in the frame that built it; for HMAC over SHA-384
    /// and SHA-512 that copy holds the key XOR the pads. Here the state is
    /// built where `slot` lies. Any value already in `slot` is dropped, which
    /// wipes it, first. Refuses as `new` does, and then leaves `slot` as it
    /// was. Finish it with [`Mac::finalize_in_place`], which does not move
    /// it either.
    fn new_in<'a>(slot: &'a mut Option<Self>, key: &[u8]) -> Result<&'a mut Self>
    where
        Self: Sized,
    {
        Ok(slot.insert(Self::new(key)?))
    }

    /// Produce the tag without moving the instance.
    ///
    /// The instance is spent afterwards: drop it, which wipes it, and do not
    /// absorb into it again. [`Mac::finalize`] takes the instance by value,
    /// and the moved-from original stays in the caller's frame. Refuses as
    /// `finalize` does. The default finishes a clone.
    fn finalize_in_place(&mut self) -> Result<Self::Tag> {
        self.clone().finalize()
    }

    /// One-shot authentication.
    fn mac(key: &[u8], data: &[u8]) -> Result<Self::Tag>
    where
        Self: Sized,
    {
        let mut m = Self::new(key)?;
        m.update(data);
        m.finalize()
    }

    /// Constant-time tag verification.
    ///
    /// Returns [`crate::ErrorKind::AuthenticationFailed`] on mismatch and
    /// never reveals *where* the tags diverged.
    fn verify(key: &[u8], data: &[u8], tag: &[u8]) -> Result<()>
    where
        Self: Sized,
    {
        let expected = Self::mac(key, data)?;
        if crate::ct::verify(expected.as_ref(), tag) {
            Ok(())
        } else {
            Err(crate::err!(AuthenticationFailed, "mac tag"))
        }
    }
}

impl<T: internal::Mac> Mac for T {
    type Tag = <T as internal::Mac>::Tag;
    const TAG_LEN: usize = <T as internal::Mac>::TAG_LEN;

    fn new(key: &[u8]) -> Result<Self> {
        <T as internal::Mac>::new(key)
    }

    fn update(&mut self, data: &[u8]) {
        <T as internal::Mac>::update(self, data)
    }

    fn finalize(self) -> Result<Self::Tag> {
        crate::module::operational()?;
        Ok(<T as internal::Mac>::finalize(self))
    }

    fn new_in<'a>(slot: &'a mut Option<Self>, key: &[u8]) -> Result<&'a mut Self> {
        <T as internal::Mac>::new_in(slot, key)
    }

    fn finalize_in_place(&mut self) -> Result<Self::Tag> {
        crate::module::operational()?;
        Ok(<T as internal::Mac>::finalize_in_place(self))
    }

    /// The implementation's own one-shot path, behind the same refusal.
    ///
    /// Through 0.3.0 this was the trait's default -- `new`, `update` and
    /// `finalize` -- so a caller through this trait never reached the
    /// one-shot paths the implementations provide, HMAC's among them, which
    /// the library's own callers, through the internal trait, did reach.
    fn mac(key: &[u8], data: &[u8]) -> Result<Self::Tag> {
        crate::module::operational()?;
        <T as internal::Mac>::mac(key, data)
    }
}

/// A fixed-width block cipher primitive (raw ECB core, for use inside modes).
pub trait BlockCipher: Algorithm {
    /// Block size in bytes.
    const BLOCK_LEN: usize;
    /// Accepted key length in bytes.
    const KEY_LEN: usize;

    /// Expand a key into a round-key schedule.
    fn new(key: &[u8]) -> Result<Self>
    where
        Self: Sized;

    /// Encrypt a single block in place.
    fn encrypt_block(&self, block: &mut [u8]) -> Result<()>;

    /// Decrypt a single block in place.
    fn decrypt_block(&self, block: &mut [u8]) -> Result<()>;

    /// Encrypt a whole number of blocks in place.
    ///
    /// The default implementation loops over [`encrypt_block`][Self::encrypt_block].
    /// Backends with instruction-level parallelism override it: AES-NI has a
    /// pipelined round instruction, so encrypting eight independent blocks at
    /// once is several times faster than eight sequential calls. Counter-based
    /// modes route through here for exactly that reason.
    ///
    /// Returns [`crate::ErrorKind::InvalidLength`] if `data` is not a whole
    /// number of blocks.
    fn encrypt_blocks(&self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(Self::BLOCK_LEN) {
            return Err(crate::err!(InvalidLength, "batch must be block-aligned"));
        }
        for block in data.chunks_mut(Self::BLOCK_LEN) {
            self.encrypt_block(block)?;
        }
        Ok(())
    }

    /// Decrypt a whole number of blocks in place.
    ///
    /// The default loops over [`decrypt_block`][Self::decrypt_block]; AES
    /// overrides it with its backend's interleaved path, for the modes whose
    /// decryption is parallel (CBC, XTS, OCB).
    ///
    /// Returns [`crate::ErrorKind::InvalidLength`] if `data` is not a whole
    /// number of blocks.
    fn decrypt_blocks(&self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(Self::BLOCK_LEN) {
            return Err(crate::err!(InvalidLength, "batch must be block-aligned"));
        }
        for block in data.chunks_mut(Self::BLOCK_LEN) {
            self.decrypt_block(block)?;
        }
        Ok(())
    }

    /// CBC-encrypt a whole number of blocks in place: each block is XORed
    /// with `chain` and enciphered, and the result becomes the next `chain`.
    /// On return `chain`, one block long, holds the last ciphertext block.
    ///
    /// CBC encryption is one chain through the cipher and cannot be
    /// parallelised; a backend overrides this to keep the chaining value out
    /// of memory between blocks. The default loops over
    /// [`encrypt_block`][Self::encrypt_block].
    ///
    /// Returns [`crate::ErrorKind::InvalidLength`] if `chain` is not one block
    /// or `data` is not a whole number of blocks.
    fn cbc_encrypt_blocks(&self, chain: &mut [u8], data: &mut [u8]) -> Result<()> {
        if chain.len() != Self::BLOCK_LEN || !data.len().is_multiple_of(Self::BLOCK_LEN) {
            return Err(crate::err!(InvalidLength, "cbc chain or batch length"));
        }
        for block in data.chunks_mut(Self::BLOCK_LEN) {
            for (b, c) in block.iter_mut().zip(chain.iter()) {
                *b ^= *c;
            }
            self.encrypt_block(block)?;
            chain.copy_from_slice(block);
        }
        Ok(())
    }

    /// CBC-decrypt a whole number of blocks in place: each block is
    /// deciphered and XORed with `chain`, and its ciphertext becomes the next
    /// `chain`. On return `chain` holds the last ciphertext block.
    ///
    /// Unlike encryption this is parallel, since every block needs only its
    /// own ciphertext and the one before; a backend overrides it to decrypt
    /// several at once. The default loops over
    /// [`decrypt_block`][Self::decrypt_block].
    ///
    /// Returns [`crate::ErrorKind::InvalidLength`] if `chain` is not one block
    /// or `data` is not a whole number of blocks, or the block is wider than
    /// 64 bytes.
    fn cbc_decrypt_blocks(&self, chain: &mut [u8], data: &mut [u8]) -> Result<()> {
        const MAX: usize = 64;
        let n = Self::BLOCK_LEN;
        if chain.len() != n || n > MAX || !data.len().is_multiple_of(n) {
            return Err(crate::err!(InvalidLength, "cbc chain or batch length"));
        }
        let mut saved = [0u8; MAX];
        let mut result = Ok(());
        for block in data.chunks_mut(n) {
            saved[..n].copy_from_slice(block);
            if let Err(e) = self.decrypt_block(block) {
                result = Err(e);
                break;
            }
            for (b, c) in block.iter_mut().zip(chain.iter()) {
                *b ^= *c;
            }
            chain.copy_from_slice(&saved[..n]);
        }
        crate::Zeroize::zeroize(&mut saved[..]);
        result
    }

    /// Absorb a whole number of blocks into a CBC-MAC chaining value: for
    /// each block, `chain = E(chain ^ block)`. CMAC, CCM's MAC and SIV's S2V
    /// are built on this. Serial, as [`cbc_encrypt_blocks`][Self::cbc_encrypt_blocks] is.
    ///
    /// Returns [`crate::ErrorKind::InvalidLength`] if `chain` is not one block
    /// or `data` is not a whole number of blocks.
    fn cbc_mac_blocks(&self, chain: &mut [u8], data: &[u8]) -> Result<()> {
        if chain.len() != Self::BLOCK_LEN || !data.len().is_multiple_of(Self::BLOCK_LEN) {
            return Err(crate::err!(InvalidLength, "cbc-mac chain or batch length"));
        }
        for block in data.chunks(Self::BLOCK_LEN) {
            for (c, b) in chain.iter_mut().zip(block.iter()) {
                *c ^= *b;
            }
            self.encrypt_block(chain)?;
        }
        Ok(())
    }

    /// XOR `data` with the counter-mode keystream that starts at `counter`,
    /// a whole block read as one big-endian integer and incremented by one,
    /// modulo `2^(8 * BLOCK_LEN)`, per block (SP 800-38A section 6.5 and
    /// Appendix B.1). `data` may end in a partial block. On return `counter`
    /// is the first block not used.
    ///
    /// The default encrypts the counter blocks in batches through
    /// [`encrypt_blocks`][Self::encrypt_blocks]; a backend overrides it to
    /// keep the keystream in registers.
    ///
    /// Returns [`crate::ErrorKind::InvalidLength`] if `counter` is not one
    /// block, or the block is wider than 256 bytes.
    fn ctr_xor(&self, counter: &mut [u8], data: &mut [u8]) -> Result<()> {
        const SCRATCH: usize = 256;
        let n = Self::BLOCK_LEN;
        if counter.len() != n || n == 0 || n > SCRATCH {
            return Err(crate::err!(InvalidLength, "ctr counter length"));
        }
        let per_batch = SCRATCH / n;
        let mut keystream = [0u8; SCRATCH];
        let mut result = Ok(());
        for chunk in data.chunks_mut(n * per_batch) {
            let blocks = chunk.len().div_ceil(n);
            for ks in keystream[..blocks * n].chunks_exact_mut(n) {
                ks.copy_from_slice(counter);
                for byte in counter.iter_mut().rev() {
                    let (v, carry) = byte.overflowing_add(1);
                    *byte = v;
                    if !carry {
                        break;
                    }
                }
            }
            if let Err(e) = self.encrypt_blocks(&mut keystream[..blocks * n]) {
                result = Err(e);
                break;
            }
            for (d, k) in chunk.iter_mut().zip(keystream.iter()) {
                *d ^= *k;
            }
        }
        crate::Zeroize::zeroize(&mut keystream[..]);
        result
    }
}

/// An authenticated cipher with associated data.
pub trait Aead: Algorithm {
    /// Key length in bytes.
    const KEY_LEN: usize;
    /// Nonce length in bytes.
    const NONCE_LEN: usize;
    /// Authentication tag length in bytes.
    const TAG_LEN: usize;

    /// Bind a key to a cipher instance.
    fn new(key: &[u8]) -> Result<Self>
    where
        Self: Sized;

    /// Bind a key to a cipher instance built in `slot`, in place, and return
    /// it.
    ///
    /// [`Aead::new`] returns the keyed instance by value, and the copy that
    /// return makes -- the expanded key, and for AES-GCM the hash key and its
    /// powers -- is left in the frame that built it, where nothing wipes it.
    /// Here the instance is keyed where `slot` lies, which the caller owns
    /// and drops. Any value already in `slot` is dropped, which wipes it,
    /// first. Refuses as `new` does, and then leaves `slot` empty or as it
    /// was. AES-GCM and ChaCha20-Poly1305 key in place; the default stores
    /// `new`'s result, which gives the same instance.
    fn new_in<'a>(slot: &'a mut Option<Self>, key: &[u8]) -> Result<&'a mut Self>
    where
        Self: Sized,
    {
        Ok(slot.insert(Self::new(key)?))
    }

    /// Encrypt `in_out` in place and write the tag to `tag`.
    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()>;

    /// Verify `tag` and decrypt `in_out` in place.
    ///
    /// On failure `in_out` is zeroized before returning, so a caller that
    /// ignores the error cannot expose unauthenticated plaintext.
    fn open_detached(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<()>;
}

/// A key derivation function that expands keying material to a requested length.
pub trait Kdf: Algorithm {
    /// Derive `out.len()` bytes from the supplied inputs.
    fn derive(secret: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()>;
}

/// A deterministic random bit generator (SP 800-90A).
pub trait Drbg: Algorithm {
    /// Instantiate from entropy input, a nonce, and an optional personalization
    /// string.
    fn instantiate(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<Self>
    where
        Self: Sized;

    /// Reseed with fresh entropy and optional additional input.
    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<()>;

    /// Fill `out` with generated bits, honouring the reseed interval.
    fn generate(&mut self, additional: &[u8], out: &mut [u8]) -> Result<()>;
}

/// A source of random bytes suitable for key generation.
pub trait RandomSource {
    /// Fill `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]) -> Result<()>;
}

/// The FIPS 203 ML-KEM-1024 operations used by protocol adapters.
///
/// The fixed-size buffers carry the standard's wire encodings. Adapters that
/// take this trait can use an ML-KEM-1024 implementation already linked into
/// the same application.
pub trait MlKem1024: Algorithm {
    /// Generate a fresh encapsulation key and its secret decapsulation key.
    fn keygen(
        rng: &mut dyn RandomSource,
        encapsulation_key: &mut [u8; 1568],
        decapsulation_key: &mut [u8; 3168],
    ) -> Result<()>;

    /// Check the encapsulation key as in FIPS 203 §7.2, then produce a
    /// ciphertext and shared secret with fresh randomness.
    fn encapsulate(
        rng: &mut dyn RandomSource,
        encapsulation_key: &[u8; 1568],
        ciphertext: &mut [u8; 1568],
        shared_secret: &mut [u8; 32],
    ) -> Result<()>;

    /// Recover the shared secret. Use FIPS 203 implicit rejection whenever
    /// ciphertext verification fails, returning the resulting secret.
    fn decapsulate(
        decapsulation_key: &[u8; 3168],
        ciphertext: &[u8; 1568],
        shared_secret: &mut [u8; 32],
    ) -> Result<()>;
}

/// The FIPS 203 ML-KEM-768 operations used by protocol adapters.
///
/// The same shape as [`MlKem1024`], at ML-KEM-768's sizes. Adapters take it
/// only to pair ML-KEM-768 with a classical exchange, as the TLS hybrids of
/// RFC 10024 do: this library never deploys ML-KEM alone.
pub trait MlKem768: Algorithm {
    /// Generate a fresh encapsulation key and its secret decapsulation key.
    fn keygen(
        rng: &mut dyn RandomSource,
        encapsulation_key: &mut [u8; 1184],
        decapsulation_key: &mut [u8; 2400],
    ) -> Result<()>;

    /// Check the encapsulation key as in FIPS 203 §7.2, then produce a
    /// ciphertext and shared secret with fresh randomness.
    fn encapsulate(
        rng: &mut dyn RandomSource,
        encapsulation_key: &[u8; 1184],
        ciphertext: &mut [u8; 1088],
        shared_secret: &mut [u8; 32],
    ) -> Result<()>;

    /// Recover the shared secret. Use FIPS 203 implicit rejection whenever
    /// ciphertext verification fails, returning the resulting secret.
    fn decapsulate(
        decapsulation_key: &[u8; 2400],
        ciphertext: &[u8; 1088],
        shared_secret: &mut [u8; 32],
    ) -> Result<()>;
}

/// A Diffie-Hellman style key agreement scheme.
pub trait KeyAgreement: Algorithm {
    /// Private key (scalar) length in bytes.
    const PRIVATE_KEY_LEN: usize;
    /// Public key (encoded point) length in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Shared secret length in bytes.
    const SHARED_SECRET_LEN: usize;

    /// Compute the public key for a private key.
    fn public_key(private_key: &[u8], out: &mut [u8]) -> Result<()>;

    /// Compute the shared secret from our private key and their public key.
    fn agree(private_key: &[u8], peer_public_key: &[u8], out: &mut [u8]) -> Result<()>;
}

/// A digital signature scheme.
pub trait SignatureScheme: Algorithm {
    /// Seed / private key length in bytes.
    const PRIVATE_KEY_LEN: usize;
    /// Public key length in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Signature length in bytes.
    const SIGNATURE_LEN: usize;

    /// Derive the public key from a private key.
    fn public_key(private_key: &[u8], out: &mut [u8]) -> Result<()>;

    /// Sign `message`, writing exactly [`Self::SIGNATURE_LEN`] bytes.
    fn sign(private_key: &[u8], message: &[u8], signature: &mut [u8]) -> Result<()>;

    /// Verify a signature, returning [`crate::ErrorKind::AuthenticationFailed`]
    /// when it does not check out.
    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()>;
}

/// A known-answer test an implementation runs to satisfy FIPS 140-3 CAST
/// requirements.
///
/// Implemented by every approved algorithm so `ic-fips` can enumerate and drive
/// the full self-test suite without hard-coding a list.
pub trait SelfTest {
    /// Run the algorithm's known-answer test.
    ///
    /// Returns [`crate::ErrorKind::SelfTestFailed`] if the computed value does
    /// not match the embedded vector.
    fn self_test() -> Result<()>;
}
