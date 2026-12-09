//! Object identifiers, as DER content bytes.
//!
//! # Derived, not pasted
//!
//! Each constant below is accompanied by the dotted arc it encodes, and
//! `tests::every_oid_matches_its_dotted_form` re-encodes that arc with an
//! independent encoder written from X.690 §8.19 and compares. A mistyped byte
//! here would otherwise be invisible: the wrong OID parses cleanly, matches
//! nothing, and turns into "unsupported algorithm" at some distance from the
//! cause.

/// `rsaEncryption`, 1.2.840.113549.1.1.1 (PKCS#1).
pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// `id-RSASSA-PSS`, 1.2.840.113549.1.1.10.
pub const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

/// `id-ecPublicKey`, 1.2.840.10045.2.1 (SEC1 / RFC 5480).
pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// `prime256v1` (P-256, secp256r1), 1.2.840.10045.3.1.7.
pub const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// `secp384r1` (P-384), 1.3.132.0.34.
pub const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// `secp521r1` (P-521), 1.3.132.0.35.
pub const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

/// `id-Ed25519`, 1.3.101.112 (RFC 8410).
pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// `id-Ed448`, 1.3.101.113 (RFC 8410).
pub const ED448: &[u8] = &[0x2b, 0x65, 0x71];

/// `id-X25519`, 1.3.101.110 (RFC 8410).
pub const X25519: &[u8] = &[0x2b, 0x65, 0x6e];

/// `id-PBES2`, 1.2.840.113549.1.5.13 (RFC 8018).
pub const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];

/// `id-PBKDF2`, 1.2.840.113549.1.5.12 (RFC 8018).
pub const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];

/// `id-hmacWithSHA256`, 1.2.840.113549.2.9 (RFC 8018).
pub const HMAC_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];

/// `id-aes256-CBC`, 2.16.840.1.101.3.4.1.42 (RFC 3565).
pub const AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

/// `ecdsa-with-SHA256`, 1.2.840.10045.4.3.2.
pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// `ecdsa-with-SHA384`, 1.2.840.10045.4.3.3.
pub const ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
/// `id-ml-dsa-44`, 2.16.840.1.101.3.4.3.17.
pub const ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
/// `id-ml-dsa-65`, 2.16.840.1.101.3.4.3.18.
pub const ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
/// `id-ml-dsa-87`, 2.16.840.1.101.3.4.3.19.
pub const ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
/// `id-alg-hss-lms-hashsig`, 1.2.840.113549.1.9.16.3.17 (RFC 9708, RFC 9802).
pub const HSS_LMS: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x11,
];
/// `id-slh-dsa-sha2-128s`, 2.16.840.1.101.3.4.3.20 (RFC 9909).
pub const SLH_DSA_SHA2_128S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14];
/// `id-slh-dsa-sha2-128f`, 2.16.840.1.101.3.4.3.21 (RFC 9909).
pub const SLH_DSA_SHA2_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15];
/// `id-slh-dsa-sha2-192s`, 2.16.840.1.101.3.4.3.22 (RFC 9909).
pub const SLH_DSA_SHA2_192S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x16];
/// `id-slh-dsa-sha2-192f`, 2.16.840.1.101.3.4.3.23 (RFC 9909).
pub const SLH_DSA_SHA2_192F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x17];
/// `id-slh-dsa-sha2-256s`, 2.16.840.1.101.3.4.3.24 (RFC 9909).
pub const SLH_DSA_SHA2_256S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18];
/// `id-slh-dsa-sha2-256f`, 2.16.840.1.101.3.4.3.25 (RFC 9909).
pub const SLH_DSA_SHA2_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x19];
/// `id-slh-dsa-shake-128s`, 2.16.840.1.101.3.4.3.26 (RFC 9909).
pub const SLH_DSA_SHAKE_128S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1a];
/// `id-slh-dsa-shake-128f`, 2.16.840.1.101.3.4.3.27 (RFC 9909).
pub const SLH_DSA_SHAKE_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1b];
/// `id-slh-dsa-shake-192s`, 2.16.840.1.101.3.4.3.28 (RFC 9909).
pub const SLH_DSA_SHAKE_192S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1c];
/// `id-slh-dsa-shake-192f`, 2.16.840.1.101.3.4.3.29 (RFC 9909).
pub const SLH_DSA_SHAKE_192F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1d];
/// `id-slh-dsa-shake-256s`, 2.16.840.1.101.3.4.3.30 (RFC 9909).
pub const SLH_DSA_SHAKE_256S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1e];
/// `id-slh-dsa-shake-256f`, 2.16.840.1.101.3.4.3.31 (RFC 9909).
pub const SLH_DSA_SHAKE_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f];
/// `pkcs-9-at-extensionRequest`, 1.2.840.113549.1.9.14 (RFC 2985).
pub const EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
/// `id-at-commonName`, 2.5.4.3.
pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// `id-ce-subjectKeyIdentifier`, 2.5.29.14.
pub const SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x0e];
/// `id-ce-keyUsage`, 2.5.29.15.
pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// `id-ce-subjectAltName`, 2.5.29.17.
pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// `id-ce-basicConstraints`, 2.5.29.19.
pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// `id-ce-authorityKeyIdentifier`, 2.5.29.35.
pub const AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x23];
/// `id-ce-extKeyUsage`, 2.5.29.37.
pub const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// `id-kp-serverAuth`, 1.3.6.1.5.5.7.3.1.
pub const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// `id-kp-clientAuth`, 1.3.6.1.5.5.7.3.2.
pub const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
/// `id-kp-timeStamping`, 1.3.6.1.5.5.7.3.8 (RFC 3161 section 2.3).
pub const TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

/// `id-sha1`, 1.3.14.3.2.26. Recognised so that it can be refused by name.
pub const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
/// `id-sha256`, 2.16.840.1.101.3.4.2.1.
pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// `id-sha384`, 2.16.840.1.101.3.4.2.2.
pub const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
/// `id-sha512`, 2.16.840.1.101.3.4.2.3.
pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
/// `ecdsa-with-SHA512`, 1.2.840.10045.4.3.4.
pub const ECDSA_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
/// `sha256WithRSAEncryption`, 1.2.840.113549.1.1.11.
pub const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
/// `sha384WithRSAEncryption`, 1.2.840.113549.1.1.12.
pub const SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
/// `sha512WithRSAEncryption`, 1.2.840.113549.1.1.13.
pub const SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
/// `id-mgf1`, 1.2.840.113549.1.1.8 (RFC 8017).
pub const MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];

/// `id-signedData`, 1.2.840.113549.1.7.2 (RFC 5652).
pub const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
/// `id-contentType`, 1.2.840.113549.1.9.3 (RFC 5652 section 11.1).
pub const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
/// `id-messageDigest`, 1.2.840.113549.1.9.4 (RFC 5652 section 11.2).
pub const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
/// `id-ct-TSTInfo`, 1.2.840.113549.1.9.16.1.4 (RFC 3161 section 2.4.2).
pub const CT_TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
/// `id-aa-signingCertificate`, 1.2.840.113549.1.9.16.2.12 (RFC 2634 section
/// 5.4).
pub const SIGNING_CERTIFICATE: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c,
];
/// `id-aa-signingCertificateV2`, 1.2.840.113549.1.9.16.2.47 (RFC 5035).
pub const SIGNING_CERTIFICATE_V2: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f,
];

/// The algorithm an object identifier names, for the key formats this crate
/// understands.
///
/// A closed vocabulary rather than a raw OID slice: an unknown OID becomes
/// [`KeyAlgorithm::Unknown`] at the parse boundary, so downstream code matches
/// on a variant instead of comparing byte strings at each use.
///
/// Non-exhaustive: a release that adds an algorithm adds a variant, so a match
/// outside this crate needs a wildcard arm. Ed448 was one such addition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// RSA, any padding. The key itself does not fix the padding.
    Rsa,
    /// ECDSA or ECDH over P-256.
    EcP256,
    /// ECDSA or ECDH over P-384.
    EcP384,
    /// ECDSA or ECDH over P-521.
    EcP521,
    /// Ed25519 signatures.
    Ed25519,
    /// Ed448 signatures.
    Ed448,
    /// X25519 key agreement.
    X25519,
    /// An algorithm this build does not implement.
    ///
    /// Carried rather than rejected so a caller can report *which* algorithm a
    /// key uses. Nothing here will operate on it.
    Unknown,
}

impl KeyAlgorithm {
    /// Stable identifier, matching the ontology where one exists.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::EcP256 => "p256",
            Self::EcP384 => "p384",
            Self::EcP521 => "p521",
            Self::Ed25519 => "ed25519",
            Self::Ed448 => "ed448",
            Self::X25519 => "x25519",
            Self::Unknown => "unknown",
        }
    }

    /// The uncompressed public-key length for the elliptic-curve algorithms.
    pub const fn public_key_len(self) -> Option<usize> {
        match self {
            Self::EcP256 => Some(65),
            Self::EcP384 => Some(97),
            // 521 bits round up to 66 bytes per coordinate, so the
            // uncompressed point is 1 + 2 * 66.
            Self::EcP521 => Some(133),
            Self::Ed25519 | Self::X25519 => Some(32),
            Self::Ed448 => Some(57),
            Self::Rsa | Self::Unknown => None,
        }
    }

    /// The private-key length for the algorithms with a fixed one.
    pub const fn private_key_len(self) -> Option<usize> {
        match self {
            Self::EcP256 => Some(32),
            Self::EcP384 => Some(48),
            Self::EcP521 => Some(66),
            Self::Ed25519 | Self::X25519 => Some(32),
            Self::Ed448 => Some(57),
            Self::Rsa | Self::Unknown => None,
        }
    }
}

/// Resolve a named curve OID to its algorithm.
pub(crate) fn curve_from_oid(oid: &[u8]) -> KeyAlgorithm {
    if oid == P256 {
        KeyAlgorithm::EcP256
    } else if oid == P384 {
        KeyAlgorithm::EcP384
    } else if oid == P521 {
        KeyAlgorithm::EcP521
    } else {
        KeyAlgorithm::Unknown
    }
}

/// The named-curve OID for an elliptic-curve algorithm.
pub(crate) fn curve_oid(alg: KeyAlgorithm) -> Option<&'static [u8]> {
    match alg {
        KeyAlgorithm::EcP256 => Some(P256),
        KeyAlgorithm::EcP384 => Some(P384),
        KeyAlgorithm::EcP521 => Some(P521),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a dotted OID from X.690 §8.19: the first two arcs collapse into
    /// `40 * a + b`, and every arc after that is base-128, big-endian, with the
    /// high bit set on all but the final byte.
    fn encode_oid(arcs: &[u32]) -> std::vec::Vec<u8> {
        assert!(arcs.len() >= 2, "an oid has at least two arcs");
        assert!(arcs[0] <= 2, "the first arc is 0, 1, or 2");
        let mut out = std::vec::Vec::new();
        let emit = |mut v: u32, out: &mut std::vec::Vec<u8>| {
            let mut stack = [0u8; 5];
            let mut n = 0;
            loop {
                stack[n] = (v & 0x7f) as u8;
                n += 1;
                v >>= 7;
                if v == 0 {
                    break;
                }
            }
            for i in (0..n).rev() {
                let last = i == 0;
                out.push(if last { stack[i] } else { stack[i] | 0x80 });
            }
        };
        emit(arcs[0] * 40 + arcs[1], &mut out);
        for arc in &arcs[2..] {
            emit(*arc, &mut out);
        }
        out
    }

    #[test]
    fn the_reference_encoder_matches_the_textbook_example() {
        // X.690's own example: 2.999.3 encodes as 88 37 03.
        assert_eq!(encode_oid(&[2, 999, 3]), std::vec![0x88, 0x37, 0x03]);
        // 1.2.840 -> 2a 86 48, the prefix of every PKCS OID.
        assert_eq!(encode_oid(&[1, 2, 840]), std::vec![0x2a, 0x86, 0x48]);
    }

    #[test]
    fn every_oid_matches_its_dotted_form() {
        let cases: &[(&[u8], &[u32], &str)] = &[
            (
                RSA_ENCRYPTION,
                &[1, 2, 840, 113549, 1, 1, 1],
                "rsaEncryption",
            ),
            (RSASSA_PSS, &[1, 2, 840, 113549, 1, 1, 10], "id-RSASSA-PSS"),
            (EC_PUBLIC_KEY, &[1, 2, 840, 10045, 2, 1], "id-ecPublicKey"),
            (PBES2, &[1, 2, 840, 113549, 1, 5, 13], "id-PBES2"),
            (PBKDF2, &[1, 2, 840, 113549, 1, 5, 12], "id-PBKDF2"),
            (
                HMAC_WITH_SHA256,
                &[1, 2, 840, 113549, 2, 9],
                "id-hmacWithSHA256",
            ),
            (
                AES256_CBC,
                &[2, 16, 840, 1, 101, 3, 4, 1, 42],
                "id-aes256-CBC",
            ),
            (P256, &[1, 2, 840, 10045, 3, 1, 7], "prime256v1"),
            (P384, &[1, 3, 132, 0, 34], "secp384r1"),
            (P521, &[1, 3, 132, 0, 35], "secp521r1"),
            (ED25519, &[1, 3, 101, 112], "id-Ed25519"),
            (ED448, &[1, 3, 101, 113], "id-Ed448"),
            (X25519, &[1, 3, 101, 110], "id-X25519"),
            (
                ECDSA_WITH_SHA256,
                &[1, 2, 840, 10045, 4, 3, 2],
                "ecdsa-with-SHA256",
            ),
            (
                ECDSA_WITH_SHA384,
                &[1, 2, 840, 10045, 4, 3, 3],
                "ecdsa-with-SHA384",
            ),
            (
                ML_DSA_44,
                &[2, 16, 840, 1, 101, 3, 4, 3, 17],
                "id-ml-dsa-44",
            ),
            (
                ML_DSA_65,
                &[2, 16, 840, 1, 101, 3, 4, 3, 18],
                "id-ml-dsa-65",
            ),
            (
                ML_DSA_87,
                &[2, 16, 840, 1, 101, 3, 4, 3, 19],
                "id-ml-dsa-87",
            ),
            (
                HSS_LMS,
                &[1, 2, 840, 113549, 1, 9, 16, 3, 17],
                "id-alg-hss-lms-hashsig",
            ),
            (
                SLH_DSA_SHA2_128S,
                &[2, 16, 840, 1, 101, 3, 4, 3, 20],
                "id-slh-dsa-sha2-128s",
            ),
            (
                SLH_DSA_SHA2_128F,
                &[2, 16, 840, 1, 101, 3, 4, 3, 21],
                "id-slh-dsa-sha2-128f",
            ),
            (
                SLH_DSA_SHA2_192S,
                &[2, 16, 840, 1, 101, 3, 4, 3, 22],
                "id-slh-dsa-sha2-192s",
            ),
            (
                SLH_DSA_SHA2_192F,
                &[2, 16, 840, 1, 101, 3, 4, 3, 23],
                "id-slh-dsa-sha2-192f",
            ),
            (
                SLH_DSA_SHA2_256S,
                &[2, 16, 840, 1, 101, 3, 4, 3, 24],
                "id-slh-dsa-sha2-256s",
            ),
            (
                SLH_DSA_SHA2_256F,
                &[2, 16, 840, 1, 101, 3, 4, 3, 25],
                "id-slh-dsa-sha2-256f",
            ),
            (
                SLH_DSA_SHAKE_128S,
                &[2, 16, 840, 1, 101, 3, 4, 3, 26],
                "id-slh-dsa-shake-128s",
            ),
            (
                SLH_DSA_SHAKE_128F,
                &[2, 16, 840, 1, 101, 3, 4, 3, 27],
                "id-slh-dsa-shake-128f",
            ),
            (
                SLH_DSA_SHAKE_192S,
                &[2, 16, 840, 1, 101, 3, 4, 3, 28],
                "id-slh-dsa-shake-192s",
            ),
            (
                SLH_DSA_SHAKE_192F,
                &[2, 16, 840, 1, 101, 3, 4, 3, 29],
                "id-slh-dsa-shake-192f",
            ),
            (
                SLH_DSA_SHAKE_256S,
                &[2, 16, 840, 1, 101, 3, 4, 3, 30],
                "id-slh-dsa-shake-256s",
            ),
            (
                SLH_DSA_SHAKE_256F,
                &[2, 16, 840, 1, 101, 3, 4, 3, 31],
                "id-slh-dsa-shake-256f",
            ),
            (
                EXTENSION_REQUEST,
                &[1, 2, 840, 113549, 1, 9, 14],
                "pkcs-9-at-extensionRequest",
            ),
            (COMMON_NAME, &[2, 5, 4, 3], "id-at-commonName"),
            (
                SUBJECT_KEY_IDENTIFIER,
                &[2, 5, 29, 14],
                "id-ce-subjectKeyIdentifier",
            ),
            (KEY_USAGE, &[2, 5, 29, 15], "id-ce-keyUsage"),
            (SUBJECT_ALT_NAME, &[2, 5, 29, 17], "id-ce-subjectAltName"),
            (BASIC_CONSTRAINTS, &[2, 5, 29, 19], "id-ce-basicConstraints"),
            (
                AUTHORITY_KEY_IDENTIFIER,
                &[2, 5, 29, 35],
                "id-ce-authorityKeyIdentifier",
            ),
            (EXTENDED_KEY_USAGE, &[2, 5, 29, 37], "id-ce-extKeyUsage"),
            (
                SERVER_AUTH,
                &[1, 3, 6, 1, 5, 5, 7, 3, 1],
                "id-kp-serverAuth",
            ),
            (
                CLIENT_AUTH,
                &[1, 3, 6, 1, 5, 5, 7, 3, 2],
                "id-kp-clientAuth",
            ),
            (
                TIME_STAMPING,
                &[1, 3, 6, 1, 5, 5, 7, 3, 8],
                "id-kp-timeStamping",
            ),
            (SHA1, &[1, 3, 14, 3, 2, 26], "id-sha1"),
            (SHA256, &[2, 16, 840, 1, 101, 3, 4, 2, 1], "id-sha256"),
            (SHA384, &[2, 16, 840, 1, 101, 3, 4, 2, 2], "id-sha384"),
            (SHA512, &[2, 16, 840, 1, 101, 3, 4, 2, 3], "id-sha512"),
            (
                ECDSA_WITH_SHA512,
                &[1, 2, 840, 10045, 4, 3, 4],
                "ecdsa-with-SHA512",
            ),
            (
                SHA256_WITH_RSA,
                &[1, 2, 840, 113549, 1, 1, 11],
                "sha256WithRSAEncryption",
            ),
            (
                SHA384_WITH_RSA,
                &[1, 2, 840, 113549, 1, 1, 12],
                "sha384WithRSAEncryption",
            ),
            (
                SHA512_WITH_RSA,
                &[1, 2, 840, 113549, 1, 1, 13],
                "sha512WithRSAEncryption",
            ),
            (MGF1, &[1, 2, 840, 113549, 1, 1, 8], "id-mgf1"),
            (SIGNED_DATA, &[1, 2, 840, 113549, 1, 7, 2], "id-signedData"),
            (
                CONTENT_TYPE,
                &[1, 2, 840, 113549, 1, 9, 3],
                "id-contentType",
            ),
            (
                MESSAGE_DIGEST,
                &[1, 2, 840, 113549, 1, 9, 4],
                "id-messageDigest",
            ),
            (
                CT_TST_INFO,
                &[1, 2, 840, 113549, 1, 9, 16, 1, 4],
                "id-ct-TSTInfo",
            ),
            (
                SIGNING_CERTIFICATE,
                &[1, 2, 840, 113549, 1, 9, 16, 2, 12],
                "id-aa-signingCertificate",
            ),
            (
                SIGNING_CERTIFICATE_V2,
                &[1, 2, 840, 113549, 1, 9, 16, 2, 47],
                "id-aa-signingCertificateV2",
            ),
        ];
        for (constant, arcs, name) in cases {
            assert_eq!(*constant, &encode_oid(arcs)[..], "{name}");
        }
    }

    #[test]
    fn oids_are_distinct() {
        let all = [
            RSA_ENCRYPTION,
            RSASSA_PSS,
            EC_PUBLIC_KEY,
            P256,
            P384,
            P521,
            ED25519,
            ED448,
            X25519,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b, "two oids collide");
            }
        }
    }

    #[test]
    fn curve_lookup_round_trips() {
        for alg in [KeyAlgorithm::EcP256, KeyAlgorithm::EcP384] {
            let oid = curve_oid(alg).unwrap();
            assert_eq!(curve_from_oid(oid), alg);
        }
        assert_eq!(curve_from_oid(ED25519), KeyAlgorithm::Unknown);
        assert_eq!(curve_oid(KeyAlgorithm::Rsa), None);
    }

    #[test]
    fn key_lengths_match_the_curves() {
        // Uncompressed SEC1 is 0x04 plus two field elements.
        assert_eq!(KeyAlgorithm::EcP256.public_key_len(), Some(1 + 32 + 32));
        assert_eq!(KeyAlgorithm::EcP384.public_key_len(), Some(1 + 48 + 48));
        // RSA public keys have no fixed length.
        assert_eq!(KeyAlgorithm::Rsa.public_key_len(), None);
    }
}
