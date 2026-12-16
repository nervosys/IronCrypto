//! The SSH key derivation function: RFC 4253 section 7.2, as NIST SP 800-135
//! Rev. 1 section 5.2 specifies it.
//!
//! After a key exchange, both ends hold the shared secret `K` and the exchange
//! hash `H`, and the first exchange hash of the connection is its
//! `session_id`. Each of the six keys the transport needs is
//!
//! ```text
//! K_1 = HASH(K || H || X || session_id)
//! K_2 = HASH(K || H || K_1)
//! K_3 = HASH(K || H || K_1 || K_2)
//! ...
//! key = the first `out.len()` bytes of K_1 || K_2 || K_3 || ...
//! ```
//!
//! where `X` is one ASCII letter, `A` to `F`, naming the key ([`Letter`]),
//! and `HASH` is the hash of the negotiated key exchange method.
//!
//! # `K` is passed already encoded
//!
//! RFC 4253 hashes `K` in its wire encoding, not as raw bytes, and which
//! encoding depends on the key exchange method:
//!
//! - an `mpint` (RFC 4251 section 5) for the Diffie-Hellman and ECDH
//!   families -- RFC 4253 section 8, RFC 5656 section 4 and RFC 8731
//!   section 3.1, which encodes the X25519 output as an `mpint`;
//! - a `string` for the post-quantum hybrids, whose `K` is the hash of the
//!   two shared secrets (draft-ietf-sshm-mlkem-hybrid-kex, and
//!   `sntrup761x25519-sha512`).
//!
//! The two encodings differ in more than the prefix: an `mpint` drops
//! leading zero bytes and adds one where the top bit is set, so the same
//! secret hashes differently under each. Only the protocol layer knows which
//! one its method uses, so this function takes `K` as that layer encoded it,
//! length prefix included, exactly as NIST's vectors give it. It checks that
//! the four-byte prefix states the length of the rest, which turns away a
//! raw shared secret passed by mistake (it would have to begin with its own
//! length to pass); whether an `mpint` is minimal is left to the encoder.
//!
//! # Use
//!
//! Only where SSH dictates it. This is not a general KDF: nothing binds the
//! output length into the derivation, so a shorter key is a prefix of a
//! longer one, and the only separation between keys is the one letter. For
//! new designs use HKDF ([`crate::hkdf`]).
//!
//! ```
//! use ic_kdf::ssh::{derive, Letter};
//! use ic_kdf::Sha2;
//!
//! # let k = [0u8, 0, 0, 1, 0x2a]; // K as an mpint, from the key exchange
//! # let h = [0x11u8; 32];          // the exchange hash
//! # let session_id = h;            // H of the connection's first exchange
//! let mut key = [0u8; 64];         // chacha20-poly1305@openssh.com's key
//! derive(Sha2::Sha256, &k, &h, Letter::KeyClientToServer, &session_id, &mut key)?;
//! # Ok::<(), ic_core::Error>(())
//! ```

use crate::Sha2;
use ic_core::traits::internal::Digest;
use ic_core::{ensure, Result, Zeroize, Zeroizing};
use ic_hash::{Sha224, Sha256, Sha384, Sha512};

/// The longest digest any [`Sha2`] produces.
const MAX_HASH_LEN: usize = 64;

/// The letter `X` that names each key, RFC 4253 section 7.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Letter {
    /// `A`: the initial IV, client to server.
    IvClientToServer,
    /// `B`: the initial IV, server to client.
    IvServerToClient,
    /// `C`: the encryption key, client to server.
    KeyClientToServer,
    /// `D`: the encryption key, server to client.
    KeyServerToClient,
    /// `E`: the integrity key, client to server.
    MacClientToServer,
    /// `F`: the integrity key, server to client.
    MacServerToClient,
}

impl Letter {
    /// All six, in order `A` to `F`.
    pub const ALL: [Letter; 6] = [
        Letter::IvClientToServer,
        Letter::IvServerToClient,
        Letter::KeyClientToServer,
        Letter::KeyServerToClient,
        Letter::MacClientToServer,
        Letter::MacServerToClient,
    ];

    /// The ASCII byte hashed for this key: `b'A'` to `b'F'`.
    pub const fn byte(self) -> u8 {
        match self {
            Letter::IvClientToServer => b'A',
            Letter::IvServerToClient => b'B',
            Letter::KeyClientToServer => b'C',
            Letter::KeyServerToClient => b'D',
            Letter::MacClientToServer => b'E',
            Letter::MacServerToClient => b'F',
        }
    }
}

/// Derive one SSH transport key into `out`, as RFC 4253 section 7.2 and
/// SP 800-135 Rev. 1 section 5.2 define it.
///
/// - `k` is the shared secret **in its SSH wire encoding**, with its
///   four-byte length prefix: an `mpint` or a `string`, as the key exchange
///   method defines it (see the [module documentation](self)).
/// - `h` is this exchange's hash, and `session_id` the first exchange's of
///   the connection (equal to `h` on the first exchange).
/// - `out` takes the key; any non-zero length, extended as section 7.2
///   prescribes past one digest.
///
/// Refuses an empty `h`, `session_id` or `out` with `InvalidLength`, and a
/// `k` whose length prefix does not state the length of the rest with
/// `MalformedEncoding`.
pub fn derive(
    hash: Sha2,
    k: &[u8],
    h: &[u8],
    letter: Letter,
    session_id: &[u8],
    out: &mut [u8],
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(!out.is_empty(), InvalidLength, "ssh kdf output");
    ensure!(!h.is_empty(), InvalidLength, "ssh kdf exchange hash");
    ensure!(!session_id.is_empty(), InvalidLength, "ssh kdf session id");
    check_encoded(k)?;
    let x = letter.byte();
    match hash {
        Sha2::Sha224 => expand::<Sha224>(k, h, x, session_id, out),
        Sha2::Sha256 => expand::<Sha256>(k, h, x, session_id, out),
        Sha2::Sha384 => expand::<Sha384>(k, h, x, session_id, out),
        Sha2::Sha512 => expand::<Sha512>(k, h, x, session_id, out),
    }
    Ok(())
}

/// `K` must be an `mpint` or a `string`: a big-endian `uint32` length, then
/// exactly that many bytes. Both encodings share that frame, so it is all
/// that can be checked without knowing the method. A zero `K` (an empty
/// `mpint`) is refused too; no key exchange may produce it.
fn check_encoded(k: &[u8]) -> Result<()> {
    ensure!(
        k.len() > 4,
        MalformedEncoding,
        "ssh kdf: K must be passed as the key exchange encodes it, an mpint or string with its \
         length prefix"
    );
    let declared = u32::from_be_bytes([k[0], k[1], k[2], k[3]]);
    ensure!(
        u64::from(declared) == (k.len() - 4) as u64,
        MalformedEncoding,
        "ssh kdf: K's length prefix does not match its length; pass the encoded mpint or string, \
         not the raw shared secret"
    );
    Ok(())
}

/// The derivation over the digest `D`. `pub(crate)` so the tests can run it
/// over a SHA-1 of their own: NIST's SHA-1 vectors are the only ones whose
/// keys are longer than a digest, so they are what checks the extension
/// against published values -- as far as K_2, which is all they reach.
pub(crate) fn expand<D: Digest>(k: &[u8], h: &[u8], x: u8, session_id: &[u8], out: &mut [u8]) {
    let n = D::OUTPUT_LEN;
    debug_assert!(n <= MAX_HASH_LEN);
    // `K || H`, absorbed once: the prefix of every block's input.
    let mut prefix = D::new();
    prefix.update(k);
    prefix.update(h);
    // The latest block, K_i: hashed into the next block's input as well as
    // copied out.
    let mut block = Zeroizing::new([0u8; MAX_HASH_LEN]);
    for (i, chunk) in out.chunks_mut(n).enumerate() {
        let mut digest = if i == 0 {
            // K_1 = HASH(K || H || X || session_id)
            let mut first = prefix.clone();
            first.update(&[x]);
            first.update(session_id);
            first.finalize()
        } else {
            // K_{i+1} = HASH(K || H || K_1 || ... || K_i): the running
            // state already holds K || H || K_1 .. K_{i-1}.
            prefix.update(&block[..n]);
            prefix.clone().finalize()
        };
        block[..n].copy_from_slice(digest.as_ref());
        digest.as_mut().zeroize();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    // `prefix` holds K; the SHA-2 states wipe themselves on drop, and
    // `block` is wiped as it drops.
}

/// The known-answer test: NIST CAVP's SP 800-135 SSH vectors, `ssh.rsp`
/// (CAVS 14.1), `[SHA-256]` with a 1024-bit shared secret, COUNT = 0, the
/// client-to-server encryption key (`C`). See `docs/FIPS.md`.
pub fn self_test() -> Result<()> {
    let mut k = [0u8; 133];
    ic_core::codec::hex_decode(
        b"0000008100875c551cef526a4a8be1a7df27e9ed354bac9afb71f53dbae905679d14f9faf2469c53\
          457cf80a366be278965ba6255276ca2d9f4a97d271f71e50d8a9ec46253a6a906ac2c5e4f48b27a6\
          3ce08d80390a492aa43bad9d882ccac23dac88bcada4b4d426a362083dab6569c54c224dd2d87643\
          aa227693e141ad1630ce13144e",
        &mut k,
    )?;
    let mut h = [0u8; 32];
    ic_core::codec::hex_decode(
        b"0e683fc8a9ed7c2ff02def23b2745ebc99b267daa86a4aa7697239088253f642",
        &mut h,
    )?;
    let mut want = [0u8; 24];
    ic_core::codec::hex_decode(
        b"4a6314d2f7511bf88fad39fb6892f3f218cafd530e72fe43",
        &mut want,
    )?;
    let mut got = Zeroizing::new([0u8; 24]);
    // The first exchange of a connection: session_id = H.
    derive(
        Sha2::Sha256,
        &k,
        &h,
        Letter::KeyClientToServer,
        &h,
        &mut got[..],
    )?;
    ensure!(
        ic_core::ct::verify(&want, &got[..]),
        SelfTestFailed,
        "ssh-kdf"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::string::{String, ToString};
    use std::vec::Vec;

    /// SHA-1 (FIPS 180-4 section 6.1), for the tests alone: this library
    /// offers no SHA-1 for key derivation and must not (`ic_hash::Sha1Dc`
    /// exists only to check data already named by SHA-1, and this crate does
    /// not depend on it), but NIST's SHA-1 SSH vectors are the only ones
    /// that extend a key past one digest. Its correctness is checked by the
    /// same file: every IV and integrity key there is a single SHA-1 output.
    #[derive(Clone)]
    struct Sha1 {
        h: [u32; 5],
        buf: [u8; 64],
        len: usize,
        total: u64,
    }

    impl Default for Sha1 {
        fn default() -> Self {
            Sha1 {
                h: [
                    0x6745_2301,
                    0xefcd_ab89,
                    0x98ba_dcfe,
                    0x1032_5476,
                    0xc3d2_e1f0,
                ],
                buf: [0; 64],
                len: 0,
                total: 0,
            }
        }
    }

    impl Sha1 {
        fn compress(&mut self, block: &[u8; 64]) {
            let mut w = [0u32; 80];
            for t in 0..16 {
                w[t] = u32::from_be_bytes([
                    block[4 * t],
                    block[4 * t + 1],
                    block[4 * t + 2],
                    block[4 * t + 3],
                ]);
            }
            for t in 16..80 {
                w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = self.h;
            for (t, wt) in w.iter().enumerate() {
                let (f, k) = match t {
                    0..=19 => ((b & c) ^ (!b & d), 0x5a82_7999),
                    20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                    40..=59 => ((b & c) ^ (b & d) ^ (c & d), 0x8f1b_bcdc),
                    _ => (b ^ c ^ d, 0xca62_c1d6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(*wt);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            for (h, v) in self.h.iter_mut().zip([a, b, c, d, e]) {
                *h = h.wrapping_add(v);
            }
        }
    }

    impl ic_core::traits::Algorithm for Sha1 {
        const ID: &'static str = "sha-1-test-only";
        const NAME: &'static str = "SHA-1 (test only)";
    }

    impl Digest for Sha1 {
        type Output = [u8; 20];
        const OUTPUT_LEN: usize = 20;
        const BLOCK_LEN: usize = 64;

        fn update(&mut self, mut data: &[u8]) {
            self.total += data.len() as u64;
            while !data.is_empty() {
                let take = (64 - self.len).min(data.len());
                self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
                self.len += take;
                data = &data[take..];
                if self.len == 64 {
                    let block = self.buf;
                    self.compress(&block);
                    self.len = 0;
                }
            }
        }

        fn finalize(mut self) -> [u8; 20] {
            let bits = self.total * 8;
            self.update(&[0x80]);
            while self.len != 56 {
                self.update(&[0]);
            }
            self.update(&bits.to_be_bytes());
            let mut out = [0u8; 20];
            for (o, h) in out.chunks_mut(4).zip(self.h) {
                o.copy_from_slice(&h.to_be_bytes());
            }
            out
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        let s = s.trim();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The bundled NIST file's records, each with the hash header in force.
    fn nist_records() -> Vec<(String, BTreeMap<String, String>)> {
        let path = match std::env::var_os("IC_TEST_VECTORS") {
            Some(dir) => std::path::PathBuf::from(dir).join("sources/nist-cavp-kdf135/ssh.rsp"),
            None => std::path::PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testvectors/sources/nist-cavp-kdf135/ssh.rsp"
            )),
        };
        let text = std::fs::read_to_string(&path).expect("ssh.rsp is bundled");
        let mut hash = String::new();
        let mut out = Vec::new();
        let mut rec = BTreeMap::new();
        for line in text.lines().map(str::trim) {
            if let Some(h) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                if h.starts_with("SHA") {
                    hash = h.into();
                }
            } else if let Some((k, v)) = line.split_once('=') {
                rec.insert(k.trim().to_string(), v.trim().to_string());
            } else if line.is_empty() && rec.contains_key("K") {
                out.push((hash.clone(), core::mem::take(&mut rec)));
            }
        }
        if rec.contains_key("K") {
            out.push((hash, rec));
        }
        out
    }

    const FIELDS: [(Letter, &str); 6] = [
        (Letter::IvClientToServer, "Initial IV (client to server)"),
        (Letter::IvServerToClient, "Initial IV (server to client)"),
        (
            Letter::KeyClientToServer,
            "Encryption key (client to server)",
        ),
        (
            Letter::KeyServerToClient,
            "Encryption key (server to client)",
        ),
        (
            Letter::MacClientToServer,
            "Integrity key (client to server)",
        ),
        (
            Letter::MacServerToClient,
            "Integrity key (server to client)",
        ),
    ];

    /// NIST's SHA-1 records, through [`expand`] over the test's SHA-1. Every
    /// 192-bit encryption key there is one digest and four bytes of K_2, the
    /// only published values that reach the extension. K_2 only: an
    /// extension that hashed K || H || K_i alone, dropping the earlier
    /// blocks, gives the same K_2 and passes this. The next test is what
    /// catches that.
    #[test]
    fn nist_sha1_records_check_the_extension() {
        let mut checked = 0;
        let mut extended = 0;
        for (hash, r) in nist_records() {
            if hash != "SHA-1" {
                continue;
            }
            let (k, h, sid) = (unhex(&r["K"]), unhex(&r["H"]), unhex(&r["session_id"]));
            for (letter, field) in FIELDS {
                let want = unhex(&r[field]);
                let mut got = std::vec![0u8; want.len()];
                expand::<Sha1>(&k, &h, letter.byte(), &sid, &mut got);
                assert_eq!(got, want, "SHA-1 COUNT {} {field}", r["COUNT"]);
                checked += 1;
                if want.len() > 20 {
                    extended += 1;
                }
            }
        }
        // Two groups of ten records, six keys each; the ten records with a
        // 192-bit encryption key extend two keys each.
        assert_eq!(checked, 120);
        assert_eq!(extended, 20);
    }

    /// The extension against the rule, for the hashes the API offers: NIST's
    /// SHA-2 keys all fit in one digest. Three blocks and part of a fourth,
    /// each from `ic_hash` directly, so K_3 and K_4 are held to hashing every
    /// earlier block, which no published vector reaches.
    #[test]
    fn extension_matches_rfc_4253_section_7_2() {
        fn check<D: Digest>(hash: Sha2) {
            let k = [0u8, 0, 0, 3, 0x01, 0x02, 0x03];
            let h = [0x5au8; 40];
            let sid = [0xa5u8; 24];
            let n = D::OUTPUT_LEN;
            let mut blocks: Vec<Vec<u8>> = Vec::new();
            let mut first = D::new();
            first.update(&k);
            first.update(&h);
            first.update(b"C");
            first.update(&sid);
            blocks.push(first.finalize().as_ref().to_vec());
            for _ in 0..3 {
                let mut next = D::new();
                next.update(&k);
                next.update(&h);
                for b in &blocks {
                    next.update(b);
                }
                blocks.push(next.finalize().as_ref().to_vec());
            }
            let want: Vec<u8> = blocks.concat()[..3 * n + 5].to_vec();
            let mut got = std::vec![0u8; 3 * n + 5];
            derive(hash, &k, &h, Letter::KeyClientToServer, &sid, &mut got).unwrap();
            assert_eq!(got, want, "{hash:?}");
        }
        check::<Sha224>(Sha2::Sha224);
        check::<Sha256>(Sha2::Sha256);
        check::<Sha384>(Sha2::Sha384);
        check::<Sha512>(Sha2::Sha512);
    }

    /// Nothing binds the length in: a shorter key is a prefix of a longer.
    /// Documented, and pinned so a change to that is noticed.
    #[test]
    fn a_shorter_key_is_a_prefix_of_a_longer_one() {
        let k = [0u8, 0, 0, 1, 7];
        let mut short = [0u8; 16];
        let mut long = [0u8; 100];
        derive(
            Sha2::Sha256,
            &k,
            b"h",
            Letter::IvClientToServer,
            b"s",
            &mut short,
        )
        .unwrap();
        derive(
            Sha2::Sha256,
            &k,
            b"h",
            Letter::IvClientToServer,
            b"s",
            &mut long,
        )
        .unwrap();
        assert_eq!(short, long[..16]);
    }

    #[test]
    fn letters_are_a_to_f_and_separate_the_keys() {
        let bytes: Vec<u8> = Letter::ALL.iter().map(|l| l.byte()).collect();
        assert_eq!(bytes, b"ABCDEF");
        let k = [0u8, 0, 0, 1, 7];
        let mut keys = Vec::new();
        for letter in Letter::ALL {
            let mut out = [0u8; 32];
            derive(Sha2::Sha256, &k, b"h", letter, b"s", &mut out).unwrap();
            keys.push(out);
        }
        for i in 0..6 {
            for j in i + 1..6 {
                assert_ne!(keys[i], keys[j]);
            }
        }
    }

    #[test]
    fn refuses_a_raw_secret_and_empty_inputs() {
        let mut out = [0u8; 32];
        let kind = |r: Result<()>| r.unwrap_err().kind();
        let l = Letter::KeyClientToServer;
        // A raw 32-byte X25519 output: its first four bytes are not its length.
        let raw = [0x42u8; 32];
        assert_eq!(
            kind(derive(Sha2::Sha256, &raw, b"h", l, b"s", &mut out)),
            ic_core::ErrorKind::MalformedEncoding
        );
        // A prefix one too long and one too short, and a zero mpint.
        for k in [&[0u8, 0, 0, 2, 1][..], &[0, 0, 0, 0, 1, 2], &[0, 0, 0, 0]] {
            assert_eq!(
                kind(derive(Sha2::Sha256, k, b"h", l, b"s", &mut out)),
                ic_core::ErrorKind::MalformedEncoding
            );
        }
        let k = [0u8, 0, 0, 1, 7];
        assert_eq!(
            kind(derive(Sha2::Sha256, &k, b"", l, b"s", &mut out)),
            ic_core::ErrorKind::InvalidLength
        );
        assert_eq!(
            kind(derive(Sha2::Sha256, &k, b"h", l, b"", &mut out)),
            ic_core::ErrorKind::InvalidLength
        );
        assert_eq!(
            kind(derive(Sha2::Sha256, &k, b"h", l, b"s", &mut [])),
            ic_core::ErrorKind::InvalidLength
        );
    }

    #[test]
    fn self_test_passes() {
        self_test().unwrap();
    }
}
