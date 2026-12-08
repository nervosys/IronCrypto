//! DER and PEM encoding for keys and signatures.
//!
//! Every other crate in this workspace speaks in raw byte arrays: a public key
//! is 65 bytes of SEC1 point, a signature is 64 bytes of `r || s`. That is the
//! right interface for the algorithms and the wrong one for the world, where
//! keys arrive as `-----BEGIN PUBLIC KEY-----` and signatures arrive inside
//! X.509 certificates. This crate is the translation layer, and nothing more:
//! it parses and serializes, and performs no cryptography, except in
//! [`pbes2`], where reading a key file means decrypting it.
//!
//! # Scope
//!
//! - [`der`]: a strict DER reader and writer. Strict is the point — see the
//!   module docs for what it refuses and why each refusal has a CVE behind it.
//! - [`PublicKeyInfo`]: `SubjectPublicKeyInfo` for RSA, P-256, P-384, Ed25519,
//!   Ed448 and X25519, plus bare PKCS#1 `RSAPublicKey`.
//! - [`PrivateKeyInfo`]: PKCS#8 `PrivateKeyInfo`, and SEC1 `ECPrivateKey`.
//! - [`ecdsa_signature`]: conversion between fixed-width `r || s` and the
//!   `Ecdsa-Sig-Value` DER that X.509 and TLS carry.
//! - [`pbes2`]: encrypted PKCS#8, `EncryptedPrivateKeyInfo` under PBES2 with
//!   PBKDF2-HMAC-SHA-256 and AES-256-CBC, as OpenSSL writes and reads it.
//! - [`pem`]: RFC 7468 textual encoding.
//! - [`cert`]: X.509 certificate *issuance*, for one fixed profile: a CA and
//!   the leaves it signs, under ECDSA, Ed25519 or ML-DSA. Certificates it
//!   writes are checked byte for byte against OpenSSL's.
//! - [`csr`]: PKCS#10 certification requests, *written*: the key holder's
//!   side of asking that CA for a certificate. Checked byte for byte against
//!   OpenSSL's too.
//! - [`tsp`]: RFC 3161 time-stamp tokens, *read*: the CMS `SignedData`, its
//!   `TSTInfo`, and the few fields of the TSA's certificate a token refers
//!   to. `ic_sig::tsp` verifies them.
//!
//! # What it does not do
//!
//! - **No certificate parsing**, beyond the serial number, names, key and
//!   extensions [`tsp::Certificate`] reads for a time-stamp token, with no
//!   validation. Reading an X.509 certificate means parsing
//!   names, validity, extensions, and policy — a much larger surface, and one
//!   where a partial implementation is worse than none. Writing one is not the
//!   same problem: [`cert`] emits only what it chooses to, so the question is
//!   whether that is correct rather than whether every input can be handled. Hand the
//!   `SubjectPublicKeyInfo` bytes from an existing X.509 parser to
//!   [`PublicKeyInfo::from_der`].
//! - **One encrypted PKCS#8 form.** [`pbes2`] reads and writes PBES2 with
//!   PBKDF2-HMAC-SHA-256 and AES-256-CBC only. PBES1, other PRFs and other
//!   ciphers are refused, not decrypted.
//! - **No PKCS#8 attributes.** The optional `[0] attributes` field is refused
//!   rather than skipped, because skipping it would mean accepting a document
//!   this crate cannot re-emit unchanged. Key-file tooling does not produce
//!   them.
//! - **No key validation.** Parsing checks structure, not mathematics. A
//!   `SubjectPublicKeyInfo` whose point is off the curve parses cleanly and
//!   fails when something tries to verify with it, which is where that check
//!   belongs.
//!
//! # No allocation
//!
//! Parsing borrows from the input. Serializing writes into a caller-supplied
//! buffer and returns the length. The crate is `no_std` with no `alloc`.
//!
//! # Example
//!
//! ```
//! # fn main() -> ic_core::Result<()> {
//! use ic_pkix::{PublicKeyInfo, pem};
//!
//! // A public key as it would arrive from a file or a certificate.
//! let key = PublicKeyInfo::Ed25519(&[0x42; 32]);
//!
//! let mut der = [0u8; 128];
//! let n = key.to_der(&mut der)?;
//! assert_eq!(PublicKeyInfo::from_der(&der[..n])?, key);
//!
//! let mut text = [0u8; 256];
//! let n = pem::encode(pem::PUBLIC_KEY, &der[..n], &mut text)?;
//! assert!(core::str::from_utf8(&text[..n]).unwrap().starts_with("-----BEGIN PUBLIC KEY-----"));
//! # Ok(())
//! # }
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

pub mod cert;
pub mod csr;
pub mod der;
pub mod ecdsa_signature;
pub mod ml_dsa;
pub mod oid;
pub mod pbes2;
pub mod pem;
pub mod private_key;
pub mod public_key;
pub mod tsp;

pub use ml_dsa::{MlDsaParameterSet, MlDsaPrivateKey};
pub use oid::KeyAlgorithm;
pub use private_key::PrivateKeyInfo;
pub use public_key::{parse_rsa_public_key, write_rsa_public_key, PublicKeyInfo};
