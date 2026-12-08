//! RFC 3161 time-stamp tokens, read: the CMS `SignedData` (RFC 5652) a
//! time-stamping authority returns, its `TSTInfo`, and the parts of the
//! TSA's X.509 certificate a token refers to.
//!
//! This module parses and performs no cryptography. `ic_sig::tsp` verifies a
//! token: it hashes, checks the signed attributes against the content and
//! the certificate, and verifies the signature. A token this module accepts
//! is well formed, not authentic.
//!
//! # What reading refuses
//!
//! Everything [`der`] refuses -- indefinite lengths, non-minimal
//! lengths and integers, BER's constructed strings, trailing bytes -- and,
//! for a token in particular:
//!
//! - a `ContentInfo` that is not `id-signedData`, a `SignedData` whose
//!   version is not 3, or whose content is not `id-ct-TSTInfo` carried in the
//!   token;
//! - any number of `SignerInfo`s but one: RFC 3161 section 2.4.2 allows the
//!   TSA's signature and no other;
//! - a `SignerInfo` without signed attributes, with signed attributes out of
//!   DER order, with an attribute type twice, or without `content-type`,
//!   `message-digest` and a signing-certificate attribute (RFC 5652 section
//!   5.3, RFC 3161 section 2.4.2, RFC 5816 section 2.2.1);
//! - a certificate other than an X.509 one in the token's `certificates`;
//! - a `TSTInfo` whose version is not 1, whose imprint is not as long as its
//!   hash, whose `genTime` breaks RFC 3161 section 2.4.2's rules, whose
//!   `ordering` is encoded as its default, or that has a critical extension;
//! - SHA-1, anywhere a hash is named, as `Unsupported`: this library does
//!   not implement it.
//!
//! The `certificates` field is not held to `SET OF` order. It is not signed,
//! and implementations write it in chain order; OpenSSL among them.
//!
//! # Certificates
//!
//! [`Certificate`] reads only what a token refers to -- the serial number,
//! issuer, subject, `SubjectPublicKeyInfo` and extensions -- and validates
//! nothing: not the signature, the validity period nor the path to a trust
//! anchor. That is the caller's, as is the extended key usage RFC 3161
//! section 2.3 requires of a TSA certificate, which
//! [`Certificate::check_time_stamping_eku`] checks.
//!
//! # No allocation
//!
//! Everything borrows from the input.

use crate::der::{self, Reader, INTEGER, OCTET_STRING, OID, SEQUENCE};
use crate::oid;
use ic_core::{ensure, err, Result};

const BOOLEAN: u8 = 0x01;
const SET: u8 = 0x31;
const GENERALIZED_TIME: u8 = 0x18;

/// A hash a token names: for its imprint, its signed attributes or a
/// certificate identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl DigestAlgorithm {
    /// The digest length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The object identifier, as DER content bytes.
    #[must_use]
    pub const fn oid(self) -> &'static [u8] {
        match self {
            Self::Sha256 => oid::SHA256,
            Self::Sha384 => oid::SHA384,
            Self::Sha512 => oid::SHA512,
        }
    }

    /// The hash an object identifier names. SHA-1 and anything else are
    /// `Unsupported`.
    pub fn from_oid(id: &[u8]) -> Result<Self> {
        match id {
            x if x == oid::SHA256 => Ok(Self::Sha256),
            x if x == oid::SHA384 => Ok(Self::Sha384),
            x if x == oid::SHA512 => Ok(Self::Sha512),
            x if x == oid::SHA1 => Err(err!(Unsupported, "sha-1 is not implemented")),
            _ => Err(err!(Unsupported, "unsupported hash algorithm")),
        }
    }
}

/// An `AlgorithmIdentifier`: the object identifier's content bytes, and the
/// parameters' whole encoding where there are any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmIdentifier<'a> {
    /// The algorithm's object identifier, as DER content bytes.
    pub oid: &'a [u8],
    /// The parameters as encoded, header included, or `None` if absent.
    pub parameters: Option<&'a [u8]>,
}

impl<'a> AlgorithmIdentifier<'a> {
    /// Read one from `r`.
    pub fn read(r: &mut Reader<'a>) -> Result<Self> {
        let mut seq = r.sequence()?;
        let oid = seq.oid()?;
        let parameters = if seq.is_empty() {
            None
        } else {
            Some(seq.any()?.2)
        };
        seq.finish()?;
        Ok(Self { oid, parameters })
    }

    /// The hash this names, with parameters absent or `NULL`: RFC 5754
    /// section 2 has implementations accept both.
    pub fn digest(&self) -> Result<DigestAlgorithm> {
        let alg = DigestAlgorithm::from_oid(self.oid)?;
        ensure!(
            matches!(self.parameters, None | Some([0x05, 0x00])),
            MalformedEncoding,
            "hash algorithm with parameters"
        );
        Ok(alg)
    }
}

/// `genTime`, as RFC 3161 section 2.4.2 requires it to be written:
/// `YYYYMMDDhhmmss[.s...]Z`, with seconds, in UTC, and a fraction only if it
/// is not zero, without trailing zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeneralizedTime<'a> {
    /// The year.
    pub year: u16,
    /// The month, 1 to 12.
    pub month: u8,
    /// The day of the month, from 1.
    pub day: u8,
    /// The hour, 0 to 23.
    pub hour: u8,
    /// The minute, 0 to 59.
    pub minute: u8,
    /// The second, 0 to 59.
    pub second: u8,
    /// The fraction of a second: its decimal digits after the point, none
    /// ending in `0`; empty for a whole second.
    pub fraction: &'a str,
    text: &'a str,
}

impl<'a> GeneralizedTime<'a> {
    /// Read a `GeneralizedTime`'s content, holding it to RFC 3161's form.
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        let text =
            core::str::from_utf8(raw).map_err(|_| err!(MalformedEncoding, "gentime not ascii"))?;
        let b = raw;
        ensure!(
            b.len() >= 15 && b[b.len() - 1] == b'Z',
            MalformedEncoding,
            "gentime must have seconds and end in Z"
        );
        let digits = |from: usize, to: usize| -> Result<u32> {
            let mut v = 0u32;
            for &c in &b[from..to] {
                ensure!(c.is_ascii_digit(), MalformedEncoding, "gentime digit");
                v = v * 10 + u32::from(c - b'0');
            }
            Ok(v)
        };
        let year = digits(0, 4)? as u16;
        let month = digits(4, 6)? as u8;
        let day = digits(6, 8)? as u8;
        let hour = digits(8, 10)? as u8;
        let minute = digits(10, 12)? as u8;
        let second = digits(12, 14)? as u8;
        ensure!(
            (1..=12).contains(&month)
                && day >= 1
                && day <= days_in_month(year, month)
                && hour < 24
                && minute < 60
                && second < 60,
            MalformedEncoding,
            "gentime out of range"
        );
        let fraction = if b.len() == 15 {
            ""
        } else {
            // A fraction: ".", at least one digit, the last not zero.
            ensure!(
                b[14] == b'.' && b.len() >= 17,
                MalformedEncoding,
                "gentime fraction"
            );
            let f = &b[15..b.len() - 1];
            ensure!(
                f.iter().all(u8::is_ascii_digit) && f[f.len() - 1] != b'0',
                MalformedEncoding,
                "gentime fraction must omit trailing zeros"
            );
            &text[15..b.len() - 1]
        };
        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            fraction,
            text,
        })
    }

    /// The time as written, `YYYYMMDDhhmmss[.s...]Z`.
    #[must_use]
    pub fn as_str(&self) -> &'a str {
        self.text
    }

    /// Whole seconds since 1970-01-01T00:00:00Z, the fraction dropped.
    #[must_use]
    pub fn unix_seconds(&self) -> i64 {
        // Howard Hinnant's days_from_civil.
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = i64::from(self.month);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        2 if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `Accuracy` (RFC 3161 section 2.4.2): how far `genTime` may be from UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Accuracy {
    /// Whole seconds.
    pub seconds: Option<u64>,
    /// Milliseconds, 1 to 999.
    pub millis: Option<u16>,
    /// Microseconds, 1 to 999.
    pub micros: Option<u16>,
}

impl Accuracy {
    fn read(content: &[u8]) -> Result<Self> {
        let mut r = Reader::new(content);
        let mut acc = Accuracy::default();
        if r.peek_tag() == Some(INTEGER) {
            acc.seconds = Some(r.unsigned_integer_u64()?);
        }
        // [0] and [1] IMPLICIT INTEGER (1..999): the module is IMPLICIT TAGS.
        for (tag, slot) in [(0x80u8, &mut acc.millis), (0x81u8, &mut acc.micros)] {
            if r.peek_tag() == Some(tag) {
                let raw = r.expect(tag)?;
                let mut v = 0u16;
                ensure!(
                    !raw.is_empty() && raw.len() <= 2 && raw[0] & 0x80 == 0,
                    MalformedEncoding,
                    "accuracy out of range"
                );
                ensure!(
                    raw.len() == 1 || raw[0] != 0 || raw[1] & 0x80 != 0,
                    MalformedEncoding,
                    "non-minimal der integer"
                );
                for &x in raw {
                    v = (v << 8) | u16::from(x);
                }
                ensure!(
                    (1..=999).contains(&v),
                    MalformedEncoding,
                    "accuracy out of range"
                );
                *slot = Some(v);
            }
        }
        r.finish()?;
        Ok(acc)
    }
}

/// `TSTInfo` (RFC 3161 section 2.4.2): what the TSA attests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TstInfo<'a> {
    /// The TSA policy under which the token was issued: an object
    /// identifier, as DER content bytes.
    pub policy: &'a [u8],
    /// The hash of the time-stamped data.
    pub imprint_algorithm: DigestAlgorithm,
    /// The hash value, exactly as long as the hash's output.
    pub hashed_message: &'a [u8],
    /// The serial number: a positive integer, big-endian, without a sign
    /// byte.
    pub serial: &'a [u8],
    /// When the token was made.
    pub gen_time: GeneralizedTime<'a>,
    /// How far `gen_time` may be from UTC, if the TSA says.
    pub accuracy: Option<Accuracy>,
    /// Whether tokens from this TSA may be ordered by `gen_time` alone.
    pub ordering: bool,
    /// The requester's nonce, echoed, big-endian without a sign byte.
    pub nonce: Option<&'a [u8]>,
    /// The TSA's name, a `GeneralName` as encoded, if given.
    pub tsa: Option<&'a [u8]>,
    /// The extensions' content, if any; none is critical.
    pub extensions: Option<&'a [u8]>,
}

impl<'a> TstInfo<'a> {
    /// Read a DER `TSTInfo`.
    pub fn parse(der: &'a [u8]) -> Result<Self> {
        let mut outer = Reader::new(der);
        let mut r = outer.sequence()?;
        outer.finish()?;
        ensure!(
            r.unsigned_integer_u64()? == 1,
            Unsupported,
            "unsupported tstinfo version"
        );
        let policy = r.oid()?;
        let mut imprint = r.sequence()?;
        let imprint_algorithm = AlgorithmIdentifier::read(&mut imprint)?.digest()?;
        let hashed_message = imprint.octet_string()?;
        imprint.finish()?;
        ensure!(
            hashed_message.len() == imprint_algorithm.output_len(),
            MalformedEncoding,
            "message imprint is not as long as its hash"
        );
        let serial = r.unsigned_integer()?;
        let gen_time = GeneralizedTime::parse(r.expect(GENERALIZED_TIME)?)?;
        let accuracy = match r.peek_tag() {
            Some(SEQUENCE) => Some(Accuracy::read(r.expect(SEQUENCE)?)?),
            _ => None,
        };
        let ordering = match r.peek_tag() {
            Some(BOOLEAN) => {
                // DEFAULT FALSE: DER writes FALSE by leaving it out.
                ensure!(
                    read_boolean(&mut r)?,
                    MalformedEncoding,
                    "ordering encoded as its default"
                );
                true
            }
            _ => false,
        };
        let nonce = match r.peek_tag() {
            Some(INTEGER) => Some(r.unsigned_integer()?),
            _ => None,
        };
        let tsa = match r.peek_tag() {
            Some(0xa0) => {
                // [0] EXPLICIT: GeneralName is a CHOICE.
                let mut inner = r.expect_nested(0xa0)?;
                let name = inner.any()?.2;
                inner.finish()?;
                Some(name)
            }
            _ => None,
        };
        let extensions = match r.peek_tag() {
            Some(0xa1) => {
                let content = r.expect(0xa1)?;
                let mut ext = Reader::new(content);
                ensure!(!ext.is_empty(), MalformedEncoding, "empty extensions");
                while !ext.is_empty() {
                    let (_, critical, _) = read_extension(&mut ext)?;
                    ensure!(
                        !critical,
                        Unsupported,
                        "critical tstinfo extension not understood"
                    );
                }
                Some(content)
            }
            _ => None,
        };
        r.finish()?;
        Ok(Self {
            policy,
            imprint_algorithm,
            hashed_message,
            serial,
            gen_time,
            accuracy,
            ordering,
            nonce,
            tsa,
            extensions,
        })
    }
}

/// A DER `BOOLEAN`: one byte, `0x00` or `0xff`.
fn read_boolean(r: &mut Reader<'_>) -> Result<bool> {
    match r.expect(BOOLEAN)? {
        [0x00] => Ok(false),
        [0xff] => Ok(true),
        _ => Err(err!(MalformedEncoding, "non-der boolean")),
    }
}

/// An `Extension`: its identifier, whether it is critical, and its value.
fn read_extension<'a>(r: &mut Reader<'a>) -> Result<(&'a [u8], bool, &'a [u8])> {
    let mut e = r.sequence()?;
    let id = e.oid()?;
    let critical = if e.peek_tag() == Some(BOOLEAN) {
        // DEFAULT FALSE, so only TRUE may be written.
        ensure!(
            read_boolean(&mut e)?,
            MalformedEncoding,
            "critical encoded as its default"
        );
        true
    } else {
        false
    };
    let value = e.octet_string()?;
    e.finish()?;
    Ok((id, critical, value))
}

/// The fields of an X.509 certificate a token refers to. Nothing is
/// validated; see the [module](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate<'a> {
    /// The whole certificate, as encoded: what an `ESSCertIDv2` hashes.
    pub der: &'a [u8],
    /// The serial number's `INTEGER` content, as written.
    pub serial: &'a [u8],
    /// The issuer `Name`, as encoded.
    pub issuer: &'a [u8],
    /// The subject `Name`, as encoded.
    pub subject: &'a [u8],
    /// The `SubjectPublicKeyInfo`, as encoded.
    pub spki: &'a [u8],
    /// The content of the `Extensions` sequence, if there is one.
    pub extensions: Option<&'a [u8]>,
}

impl<'a> Certificate<'a> {
    /// Read a DER certificate's fields.
    pub fn parse(der: &'a [u8]) -> Result<Self> {
        let mut outer = Reader::new(der);
        let mut cert = outer.sequence()?;
        outer.finish()?;
        let mut tbs = cert.sequence()?;
        AlgorithmIdentifier::read(&mut cert)?;
        cert.bit_string()?;
        cert.finish()?;

        if tbs.peek_tag() == Some(0xa0) {
            let mut v = tbs.expect_nested(0xa0)?;
            // v2 or v3; v1 is the default and is not written.
            let version = v.unsigned_integer_u64()?;
            v.finish()?;
            ensure!(
                version == 1 || version == 2,
                Unsupported,
                "unsupported certificate version"
            );
        }
        let serial = tbs.integer_bytes()?;
        AlgorithmIdentifier::read(&mut tbs)?;
        let issuer = tbs.expect_element(SEQUENCE)?;
        tbs.sequence()?; // validity
        let subject = tbs.expect_element(SEQUENCE)?;
        let spki = tbs.expect_element(SEQUENCE)?;
        for unique_id in [0x81u8, 0x82] {
            if tbs.peek_tag() == Some(unique_id) {
                tbs.expect(unique_id)?;
            }
        }
        let extensions = if tbs.peek_tag() == Some(0xa3) {
            let mut wrapper = tbs.expect_nested(0xa3)?;
            let content = wrapper.expect(SEQUENCE)?;
            wrapper.finish()?;
            let mut ext = Reader::new(content);
            ensure!(!ext.is_empty(), MalformedEncoding, "empty extensions");
            while !ext.is_empty() {
                read_extension(&mut ext)?;
            }
            Some(content)
        } else {
            None
        };
        tbs.finish()?;
        Ok(Self {
            der,
            serial,
            issuer,
            subject,
            spki,
            extensions,
        })
    }

    /// The extension `id`, as `(critical, value)`, or `None` if absent.
    /// Present twice is `MalformedEncoding`: RFC 5280 section 4.2 allows one.
    pub fn extension(&self, id: &[u8]) -> Result<Option<(bool, &'a [u8])>> {
        let Some(content) = self.extensions else {
            return Ok(None);
        };
        let mut r = Reader::new(content);
        let mut found = None;
        while !r.is_empty() {
            let (eid, critical, value) = read_extension(&mut r)?;
            if eid == id {
                ensure!(
                    found.is_none(),
                    MalformedEncoding,
                    "extension appears twice"
                );
                found = Some((critical, value));
            }
        }
        Ok(found)
    }

    /// The subject key identifier, if the certificate has one.
    pub fn subject_key_identifier(&self) -> Result<Option<&'a [u8]>> {
        match self.extension(oid::SUBJECT_KEY_IDENTIFIER)? {
            None => Ok(None),
            Some((_, value)) => {
                let mut r = Reader::new(value);
                let id = r.octet_string()?;
                r.finish()?;
                Ok(Some(id))
            }
        }
    }

    /// Check the extended key usage RFC 3161 section 2.3 requires of a TSA
    /// certificate: present once, critical, and `id-kp-timeStamping` as its
    /// only purpose.
    ///
    /// A certificate that does not meet it is `AuthenticationFailed`: it does
    /// not authorise its key to sign time-stamps. RFC 3161 asks for "only one
    /// instance of the extended key usage field extension ... with
    /// KeyPurposeID having value id-kp-timeStamping", which this reads, as
    /// OpenSSL does, as no other purpose beside it; C2PA 2.2 section 14.5.1.1
    /// forbids a time-stamping certificate that is also for OCSP signing.
    pub fn check_time_stamping_eku(&self) -> Result<()> {
        let Some((critical, value)) = self.extension(oid::EXTENDED_KEY_USAGE)? else {
            return Err(err!(
                AuthenticationFailed,
                "certificate has no extended key usage"
            ));
        };
        let mut outer = Reader::new(value);
        let mut purposes = outer.sequence()?;
        outer.finish()?;
        let first = purposes.oid()?;
        let only = purposes.is_empty();
        while !purposes.is_empty() {
            purposes.oid()?;
        }
        ensure!(
            critical,
            AuthenticationFailed,
            "extended key usage is not critical"
        );
        ensure!(
            first == oid::TIME_STAMPING && only,
            AuthenticationFailed,
            "extended key usage is not id-kp-timeStamping alone"
        );
        Ok(())
    }
}

/// How a `SignerInfo` names the certificate it was signed under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerIdentifier<'a> {
    /// The issuer `Name` as encoded, and the serial number's `INTEGER`
    /// content as written.
    IssuerAndSerialNumber {
        /// The issuer `Name`, as encoded.
        issuer: &'a [u8],
        /// The serial number's content.
        serial: &'a [u8],
    },
    /// The certificate's subject key identifier.
    SubjectKeyIdentifier(&'a [u8]),
}

impl SignerIdentifier<'_> {
    /// Whether `cert` is the certificate this names. Names are compared as
    /// encoded, byte for byte.
    pub fn matches(&self, cert: &Certificate<'_>) -> Result<bool> {
        Ok(match *self {
            Self::IssuerAndSerialNumber { issuer, serial } => {
                cert.issuer == issuer && cert.serial == serial
            }
            Self::SubjectKeyIdentifier(id) => cert.subject_key_identifier()? == Some(id),
        })
    }
}

/// `IssuerSerial` (RFC 5035): the issuer, which must be one
/// `directoryName`, and the serial number's `INTEGER` content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerSerial<'a> {
    /// The issuer `Name`, as encoded.
    pub issuer: &'a [u8],
    /// The serial number's content, as written.
    pub serial: &'a [u8],
}

/// The first `ESSCertIDv2` of a `SigningCertificateV2` attribute (RFC 5035
/// section 5.4.1): the one that identifies the signing certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EssCertIdV2<'a> {
    /// The hash over the whole certificate; SHA-256 by default.
    pub hash_algorithm: DigestAlgorithm,
    /// The certificate's hash.
    pub cert_hash: &'a [u8],
    /// The issuer and serial number, if given.
    pub issuer_serial: Option<IssuerSerial<'a>>,
}

/// The signing-certificate attribute a token carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningCertificate<'a> {
    /// `SigningCertificateV2` (RFC 5035, RFC 5816), with or without RFC
    /// 2634's `SigningCertificate` beside it.
    V2(EssCertIdV2<'a>),
    /// RFC 2634's `SigningCertificate` alone, whose `ESSCertID` is a SHA-1
    /// hash of the certificate.
    V1Only,
}

/// The `SignerInfo` of a time-stamp token: the TSA's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerInfo<'a> {
    /// The certificate it names.
    pub sid: SignerIdentifier<'a>,
    /// The hash over the content and, for most signatures, the attributes.
    pub digest_algorithm: DigestAlgorithm,
    /// The signed attributes as received, `[0]` tag included. What is signed
    /// is this with its first byte replaced by `0x31`, the `SET OF` tag (RFC
    /// 5652 section 5.4).
    pub signed_attrs: &'a [u8],
    /// The `content-type` attribute's value, an object identifier's content.
    pub content_type: &'a [u8],
    /// The `message-digest` attribute's value.
    pub message_digest: &'a [u8],
    /// The signing-certificate attribute.
    pub signing_certificate: SigningCertificate<'a>,
    /// The signature algorithm.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// The signature.
    pub signature: &'a [u8],
}

impl<'a> SignerInfo<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Self> {
        let mut si = r.sequence()?;
        let version = si.unsigned_integer_u64()?;
        let sid = match si.peek_tag() {
            Some(SEQUENCE) => {
                let mut ias = si.sequence()?;
                let issuer = ias.expect_element(SEQUENCE)?;
                let serial = ias.integer_bytes()?;
                ias.finish()?;
                SignerIdentifier::IssuerAndSerialNumber { issuer, serial }
            }
            // [0] IMPLICIT SubjectKeyIdentifier, an OCTET STRING.
            Some(0x80) => SignerIdentifier::SubjectKeyIdentifier(si.expect(0x80)?),
            _ => return Err(err!(MalformedEncoding, "signer identifier")),
        };
        // RFC 5652 section 5.3: version 1 with issuerAndSerialNumber, 3 with
        // subjectKeyIdentifier.
        let want = match sid {
            SignerIdentifier::IssuerAndSerialNumber { .. } => 1,
            SignerIdentifier::SubjectKeyIdentifier(_) => 3,
        };
        ensure!(
            version == want,
            Unsupported,
            "unsupported signerinfo version"
        );
        let digest_algorithm = AlgorithmIdentifier::read(&mut si)?.digest()?;
        let (tag, content, signed_attrs) = si.any()?;
        ensure!(
            tag == 0xa0,
            MalformedEncoding,
            "time-stamp token without signed attributes"
        );
        let attrs = read_signed_attributes(content)?;
        let signature_algorithm = AlgorithmIdentifier::read(&mut si)?;
        let signature = si.octet_string()?;
        if si.peek_tag() == Some(0xa1) {
            // Unsigned attributes: read for form, not used.
            let mut u = Reader::new(si.expect(0xa1)?);
            while !u.is_empty() {
                read_attribute(&mut u)?;
            }
        }
        si.finish()?;
        Ok(Self {
            sid,
            digest_algorithm,
            signed_attrs,
            content_type: attrs.content_type,
            message_digest: attrs.message_digest,
            signing_certificate: attrs.signing_certificate,
            signature_algorithm,
            signature,
        })
    }
}

/// An `Attribute`: its type and the content of its `SET OF` values, which
/// must not be empty.
fn read_attribute<'a>(r: &mut Reader<'a>) -> Result<(&'a [u8], &'a [u8])> {
    let mut a = r.sequence()?;
    let id = a.oid()?;
    let values = a.expect(SET)?;
    a.finish()?;
    ensure!(
        !values.is_empty(),
        MalformedEncoding,
        "attribute without a value"
    );
    der::check_set_of_order(values)?;
    Ok((id, values))
}

/// The one value of an attribute that must have exactly one.
fn single_value(values: &[u8], tag: u8) -> Result<&[u8]> {
    let mut r = Reader::new(values);
    let v = r.expect(tag)?;
    ensure!(
        r.is_empty(),
        MalformedEncoding,
        "attribute must have a single value"
    );
    Ok(v)
}

struct SignedAttrs<'a> {
    content_type: &'a [u8],
    message_digest: &'a [u8],
    signing_certificate: SigningCertificate<'a>,
}

fn read_signed_attributes(content: &[u8]) -> Result<SignedAttrs<'_>> {
    // RFC 5652 section 5.3: DER, so in SET OF order. Order does not bring a
    // repeated type together -- the length comes before it -- so each type
    // is compared with every other below.
    der::check_set_of_order(content)?;
    let mut content_type = None;
    let mut message_digest = None;
    let mut v1 = false;
    let mut v2 = None;
    let mut r = Reader::new(content);
    let mut seen: [&[u8]; 16] = [&[]; 16];
    let mut n = 0;
    while !r.is_empty() {
        let (id, values) = read_attribute(&mut r)?;
        ensure!(
            !seen[..n].contains(&id),
            MalformedEncoding,
            "attribute type appears twice"
        );
        ensure!(
            n < seen.len(),
            Unsupported,
            "more than 16 signed attributes"
        );
        seen[n] = id;
        n += 1;
        if id == oid::CONTENT_TYPE {
            let raw = single_value(values, OID)?;
            ensure!(!raw.is_empty(), MalformedEncoding, "empty der oid");
            content_type = Some(raw);
        } else if id == oid::MESSAGE_DIGEST {
            message_digest = Some(single_value(values, OCTET_STRING)?);
        } else if id == oid::SIGNING_CERTIFICATE {
            single_value(values, SEQUENCE)?;
            v1 = true;
        } else if id == oid::SIGNING_CERTIFICATE_V2 {
            v2 = Some(read_signing_certificate_v2(single_value(
                values, SEQUENCE,
            )?)?);
        }
    }
    let signing_certificate = match (v2, v1) {
        (Some(id), _) => SigningCertificate::V2(id),
        (None, true) => SigningCertificate::V1Only,
        (None, false) => {
            return Err(err!(
                MalformedEncoding,
                "time-stamp token without a signing-certificate attribute"
            ))
        }
    };
    Ok(SignedAttrs {
        content_type: content_type
            .ok_or_else(|| err!(MalformedEncoding, "no content-type attribute"))?,
        message_digest: message_digest
            .ok_or_else(|| err!(MalformedEncoding, "no message-digest attribute"))?,
        signing_certificate,
    })
}

/// `SigningCertificateV2`'s content: its first `ESSCertIDv2`.
fn read_signing_certificate_v2(content: &[u8]) -> Result<EssCertIdV2<'_>> {
    let mut r = Reader::new(content);
    let mut certs = r.sequence()?;
    if r.peek_tag() == Some(SEQUENCE) {
        r.sequence()?; // policies, not used
    }
    r.finish()?;
    ensure!(!certs.is_empty(), MalformedEncoding, "no essCertIDv2");
    let first = read_ess_cert_id_v2(&mut certs)?;
    while !certs.is_empty() {
        read_ess_cert_id_v2(&mut certs)?;
    }
    Ok(first)
}

fn read_ess_cert_id_v2<'a>(r: &mut Reader<'a>) -> Result<EssCertIdV2<'a>> {
    let mut id = r.sequence()?;
    let hash_algorithm = if id.peek_tag() == Some(SEQUENCE) {
        let alg = AlgorithmIdentifier::read(&mut id)?;
        let digest = alg.digest()?;
        // DEFAULT {algorithm id-sha256}: DER leaves that value out.
        ensure!(
            !(digest == DigestAlgorithm::Sha256 && alg.parameters.is_none()),
            MalformedEncoding,
            "essCertIDv2 hash encoded as its default"
        );
        digest
    } else {
        DigestAlgorithm::Sha256
    };
    let cert_hash = id.octet_string()?;
    ensure!(
        cert_hash.len() == hash_algorithm.output_len(),
        MalformedEncoding,
        "essCertIDv2 hash is not as long as its algorithm's"
    );
    let issuer_serial = if id.is_empty() {
        None
    } else {
        let mut is = id.sequence()?;
        let mut names = is.sequence()?;
        // One directoryName, [4] EXPLICIT Name: the only GeneralName a
        // certificate's issuer can be compared with.
        ensure!(
            names.peek_tag() == Some(0xa4),
            Unsupported,
            "issuerSerial names its issuer other than as a directoryName"
        );
        let mut dn = names.expect_nested(0xa4)?;
        let issuer = dn.expect_element(SEQUENCE)?;
        dn.finish()?;
        ensure!(
            names.is_empty(),
            Unsupported,
            "issuerSerial names its issuer more than once"
        );
        let serial = is.integer_bytes()?;
        is.finish()?;
        Some(IssuerSerial { issuer, serial })
    };
    id.finish()?;
    Ok(EssCertIdV2 {
        hash_algorithm,
        cert_hash,
        issuer_serial,
    })
}

/// An RFC 3161 `TimeStampToken`, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeStampToken<'a> {
    /// The DER `TSTInfo`, as carried: what `message-digest` hashes.
    pub tst_info_der: &'a [u8],
    /// The `TSTInfo`, read.
    pub tst_info: TstInfo<'a>,
    /// The TSA's signature.
    pub signer: SignerInfo<'a>,
    certificates: &'a [u8],
}

impl<'a> TimeStampToken<'a> {
    /// Read a DER `TimeStampToken`: a `ContentInfo` holding a `SignedData`
    /// over a `TSTInfo`.
    pub fn parse(der: &'a [u8]) -> Result<Self> {
        let mut outer = Reader::new(der);
        let mut ci = outer.sequence()?;
        outer.finish()?;
        ensure!(
            ci.oid()? == oid::SIGNED_DATA,
            MalformedEncoding,
            "time-stamp token is not signed data"
        );
        let mut explicit = ci.expect_nested(0xa0)?;
        ci.finish()?;
        let mut sd = explicit.sequence()?;
        explicit.finish()?;

        // RFC 5652 section 5.1: 3, for content other than id-data with
        // neither attribute certificates nor other certificate or revocation
        // formats.
        ensure!(
            sd.unsigned_integer_u64()? == 3,
            Unsupported,
            "unsupported signeddata version"
        );
        let digests = sd.expect(SET)?;
        der::check_set_of_order(digests)?;
        let mut d = Reader::new(digests);
        while !d.is_empty() {
            AlgorithmIdentifier::read(&mut d)?;
        }

        let mut eci = sd.sequence()?;
        ensure!(
            eci.oid()? == oid::CT_TST_INFO,
            MalformedEncoding,
            "time-stamp token content is not tstinfo"
        );
        ensure!(
            eci.peek_tag() == Some(0xa0),
            MalformedEncoding,
            "time-stamp token without its content"
        );
        let mut econtent = eci.expect_nested(0xa0)?;
        let tst_info_der = econtent.octet_string()?;
        econtent.finish()?;
        eci.finish()?;
        let tst_info = TstInfo::parse(tst_info_der)?;

        let mut certificates: &[u8] = &[];
        if sd.peek_tag() == Some(0xa0) {
            certificates = sd.expect(0xa0)?;
            let mut c = Reader::new(certificates);
            while !c.is_empty() {
                let (tag, _, whole) = c.any()?;
                ensure!(
                    tag == SEQUENCE,
                    Unsupported,
                    "certificate format other than x.509"
                );
                Certificate::parse(whole)?;
            }
        }
        if sd.peek_tag() == Some(0xa1) {
            sd.expect(0xa1)?; // revocation information, not used
        }
        let mut signers = Reader::new(sd.expect(SET)?);
        sd.finish()?;
        let signer = SignerInfo::read(&mut signers)?;
        ensure!(
            signers.is_empty(),
            MalformedEncoding,
            "time-stamp token with more than one signature"
        );
        Ok(Self {
            tst_info_der,
            tst_info,
            signer,
            certificates,
        })
    }

    /// The certificates the token carries, DER, in the order carried.
    pub fn certificates(&self) -> impl Iterator<Item = &'a [u8]> {
        let mut r = Reader::new(self.certificates);
        core::iter::from_fn(move || {
            if r.is_empty() {
                None
            } else {
                // Read once already, in `parse`.
                r.any().ok().map(|(_, _, whole)| whole)
            }
        })
    }

    /// The carried certificate the `SignerInfo` names, if there is one.
    pub fn signer_certificate(&self) -> Result<Option<Certificate<'a>>> {
        for der in self.certificates() {
            let cert = Certificate::parse(der)?;
            if self.signer.sid.matches(&cert)? {
                return Ok(Some(cert));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::ErrorKind;

    fn kind<T: core::fmt::Debug>(r: Result<T>) -> ErrorKind {
        r.expect_err("must be refused").kind()
    }

    #[test]
    fn gen_time_is_held_to_rfc_3161_section_2_4_2() {
        let t = GeneralizedTime::parse(b"19700101000000Z").unwrap();
        assert_eq!(t.unix_seconds(), 0);
        assert_eq!(t.fraction, "");
        let t = GeneralizedTime::parse(b"20000229123456.789Z").unwrap();
        assert_eq!((t.year, t.month, t.day), (2000, 2, 29));
        assert_eq!((t.hour, t.minute, t.second), (12, 34, 56));
        assert_eq!(t.fraction, "789");
        assert_eq!(t.as_str(), "20000229123456.789Z");
        // 2000-02-29T12:34:56Z, by hand: 11016 days after 1970.
        assert_eq!(t.unix_seconds(), 11_016 * 86_400 + 12 * 3600 + 34 * 60 + 56);
        for bad in [
            &b"20000229123456.780Z"[..], // trailing zero
            b"20000229123456.0Z",        // a zero fraction, written
            b"20000229123456.Z",         // a point and no digits
            b"20000229123456,5Z",        // a comma
            b"200002291234Z",            // no seconds
            b"20000229123456",           // no Z
            b"20000229123456+0000",      // an offset
            b"19000229123456Z",          // no 29 February in 1900
            b"20001301000000Z",          // month 13
            b"20000101240000Z",          // hour 24
            b"20000101000060Z",          // second 60
            b"2000010100000aZ",          // not a digit
            b"",
        ] {
            assert_eq!(
                kind(GeneralizedTime::parse(bad)),
                ErrorKind::MalformedEncoding,
                "{}",
                core::str::from_utf8(bad).unwrap()
            );
        }
    }

    #[test]
    fn accuracy_holds_its_ranges() {
        let a =
            Accuracy::read(&[0x02, 0x01, 0x01, 0x80, 0x02, 0x01, 0xf4, 0x81, 0x01, 0x64]).unwrap();
        assert_eq!(
            (a.seconds, a.millis, a.micros),
            (Some(1), Some(500), Some(100))
        );
        assert_eq!(Accuracy::read(&[]).unwrap(), Accuracy::default());
        for bad in [
            &[0x80, 0x01, 0x00][..],               // millis 0
            &[0x80, 0x02, 0x03, 0xe8],             // millis 1000
            &[0x80, 0x02, 0x00, 0x05],             // non-minimal
            &[0x81, 0x01, 0x01, 0x80, 0x01, 0x01], // out of order
        ] {
            assert_eq!(
                kind(Accuracy::read(bad)),
                ErrorKind::MalformedEncoding,
                "{bad:02x?}"
            );
        }
    }

    #[test]
    fn set_of_order_and_integers_are_der() {
        der::check_set_of_order(&[0x02, 0x01, 0x01, 0x02, 0x01, 0x02]).unwrap();
        der::check_set_of_order(&[0x02, 0x01, 0x01, 0x02, 0x01, 0x01]).unwrap();
        assert_eq!(
            kind(der::check_set_of_order(&[
                0x02, 0x01, 0x02, 0x02, 0x01, 0x01
            ])),
            ErrorKind::MalformedEncoding
        );
        // Shorter padded with zeros: 04 01 00 sorts before 04 02 00 00.
        der::check_set_of_order(&[0x04, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00]).unwrap();
        for (bytes, ok) in [
            (&[0x02, 0x01, 0x00][..], true),
            (&[0x02, 0x01, 0xff], true),
            (&[0x02, 0x02, 0x00, 0x80], true),
            (&[0x02, 0x02, 0xff, 0x7f], true),
            (&[0x02, 0x02, 0x00, 0x7f], false),
            (&[0x02, 0x02, 0xff, 0x80], false),
            (&[0x02, 0x00], false),
        ] {
            assert_eq!(
                Reader::new(bytes).integer_bytes().is_ok(),
                ok,
                "{bytes:02x?}"
            );
        }
        // A multi-byte tag is refused rather than misread.
        assert_eq!(
            kind(Reader::new(&[0x1f, 0x81, 0x00]).any()),
            ErrorKind::MalformedEncoding
        );
    }

    #[test]
    fn digests_other_than_sha_2_are_unsupported() {
        assert_eq!(
            kind(DigestAlgorithm::from_oid(oid::SHA1)),
            ErrorKind::Unsupported
        );
        assert_eq!(
            kind(DigestAlgorithm::from_oid(oid::MGF1)),
            ErrorKind::Unsupported
        );
        for d in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ] {
            assert_eq!(DigestAlgorithm::from_oid(d.oid()).unwrap(), d);
        }
        let with = |p: &'static [u8]| AlgorithmIdentifier {
            oid: oid::SHA256,
            parameters: Some(p),
        };
        assert!(with(&[0x05, 0x00]).digest().is_ok());
        assert_eq!(
            kind(with(&[0x04, 0x00]).digest()),
            ErrorKind::MalformedEncoding
        );
    }
}
