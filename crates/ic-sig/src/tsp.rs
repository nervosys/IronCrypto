//! RFC 3161 time-stamp tokens, verified.
//!
//! A time-stamping authority (TSA) signs a `TSTInfo` that says a hash
//! existed at `genTime`. [`verify`] checks that a token says that of the
//! caller's data, and that its TSA signed it:
//!
//! - the imprint is the hash of the data, under the hash the token names;
//! - the signed attributes say the content is `id-ct-TSTInfo` and carry its
//!   hash as `message-digest` (RFC 5652 sections 5.3, 11.1 and 11.2);
//! - the certificate is the one the `SignerInfo` names, and the one its
//!   `ESSCertIDv2` identifies -- by hash, and by issuer and serial number
//!   where given (RFC 5035 section 5.4.1, RFC 5816 section 2.2.1);
//! - the signature over the signed attributes verifies under that
//!   certificate's key.
//!
//! The certificate comes from the token or, where the token carries none,
//! from the caller ([`VerifyOptions::tsa_certificate`]).
//!
//! ```
//! # fn check(token: &[u8], data: &[u8]) -> ic_core::Result<()> {
//! use ic_sig::tsp::{self, VerifyOptions};
//!
//! let verified = tsp::verify(token, data, &VerifyOptions::default())?;
//! // Before trusting it: validate verified.tsa_cert_der to a trust anchor,
//! // and check its extended key usage.
//! tsp::check_time_stamping_eku(verified.tsa_cert_der)?;
//! let when = verified.gen_time.as_str(); // "YYYYMMDDhhmmss[.s...]Z"
//! # let _ = when;
//! # Ok(())
//! # }
//! ```
//!
//! # Signatures
//!
//! | `signatureAlgorithm` | Key | `digestAlgorithm` |
//! |---|---|---|
//! | `ecdsa-with-SHA256`, `-SHA384`, `-SHA512` | P-256, P-384, P-521 | SHA-256, -384, -512 respectively |
//! | `rsaEncryption` or `sha{256,384,512}WithRSAEncryption` | RSA | the hash the signature uses |
//! | `id-RSASSA-PSS`, MGF1 over the same hash, salt as long as the hash | RSA | the hash the signature uses |
//! | `id-Ed25519` | Ed25519 | SHA-512 (RFC 8419 section 3.1) |
//! | `id-ml-dsa-44` | ML-DSA-44 | SHA-256, SHA-384 or SHA-512 (RFC 9882 Table 1) |
//! | `id-ml-dsa-65` | ML-DSA-65 | SHA-384 or SHA-512 (RFC 9882 Table 1) |
//! | `id-ml-dsa-87` | ML-DSA-87 | SHA-512 (RFC 9882 Table 1) |
//!
//! For `id-ml-dsa-44`, `id-ml-dsa-65` and `id-ml-dsa-87`, the
//! `AlgorithmIdentifier` `parameters` field must be absent (RFC 9882
//! section 2; an explicit `NULL` is refused as `Unsupported`), the
//! `digestAlgorithm` must meet RFC 9882 section 3.3 Table 1 for the parameter
//! set, and verification runs pure FIPS 204 ML-DSA with an empty context
//! string over the DER `SET OF` signed attributes. As FIPS 204 algorithms,
//! all three remain available in `ic_approved_only` builds.
//!
//! Anything else is `Unsupported`, as is SHA-1 anywhere: this library does
//! not implement it. A token that identifies its certificate only by RFC
//! 2634's `ESSCertID`, which is a SHA-1 hash, is therefore `Unsupported`;
//! RFC 5816 lets a TSA use `ESSCertIDv2` instead, and where both are present
//! the `ESSCertIDv2` is checked and the `ESSCertID` is not.
//!
//! # What verification does not do
//!
//! It does not validate the TSA's certificate: not its signature, its
//! validity period, its revocation nor its path to a trust anchor, and not
//! the extended key usage RFC 3161 section 2.3 requires, which
//! [`check_time_stamping_eku`] checks. Until the caller has done all of
//! that for [`Verified::tsa_cert_der`], the token proves only that whoever
//! holds that certificate's key signed it. Nor does it check `genTime`
//! against the certificate's validity, the nonce against the caller's
//! request, or the policy against one the caller accepts: those are in
//! [`Verified`] for the caller to compare.
//!
//! # Errors
//!
//! A token that is not well formed is `MalformedEncoding`, and one this
//! library cannot check is `Unsupported`. One that is well formed but does
//! not say what it must -- a different imprint, `content-type` or
//! `message-digest`, a certificate that is not the one named, or a
//! signature that does not verify -- is `AuthenticationFailed`.
//!
//! # Allocation
//!
//! Verification copies the signed attributes once, to give them the
//! `SET OF` tag they are signed under; nothing else allocates.

use crate::PublicKey;
use alloc::vec::Vec;
use ic_core::sig::SignatureAlgorithm;
use ic_core::traits::Digest;
use ic_core::{ensure, err, Result};
use ic_pkix::der::Reader;
use ic_pkix::oid;
pub use ic_pkix::tsp::{
    Accuracy, AlgorithmIdentifier, Certificate, DigestAlgorithm, GeneralizedTime,
    SigningCertificate, TimeStampToken, TstInfo,
};

/// What the caller supplies beyond the token.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyOptions<'a> {
    /// The TSA's certificate, DER, for a token that does not carry it. If
    /// given, it is used even where the token carries one, and must be the
    /// certificate the token's `SignerInfo` names.
    pub tsa_certificate: Option<&'a [u8]>,
    /// The hash the imprint must be under; any of SHA-256, -384 and -512 if
    /// `None`.
    pub imprint_algorithm: Option<DigestAlgorithm>,
}

/// A time-stamp token that verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verified<'a> {
    /// When the TSA says the data existed.
    pub gen_time: GeneralizedTime<'a>,
    /// The token's serial number, big-endian.
    pub serial: &'a [u8],
    /// The TSA policy, an object identifier's DER content.
    pub policy: &'a [u8],
    /// The certificate the signature verified under, DER. Not validated:
    /// see the [module](self).
    pub tsa_cert_der: &'a [u8],
    /// The nonce, big-endian, if the request had one.
    pub nonce: Option<&'a [u8]>,
    /// The accuracy of `gen_time`, if the TSA states one.
    pub accuracy: Option<Accuracy>,
    /// The hash the imprint is under.
    pub imprint_algorithm: DigestAlgorithm,
    /// The signature algorithm the token was verified under.
    pub signature_algorithm: SignatureAlgorithm,
    /// The whole `TSTInfo`, read.
    pub tst_info: TstInfo<'a>,
}

/// Verify `token` as a time-stamp over `data`.
pub fn verify<'a>(
    token: &'a [u8],
    data: &[u8],
    options: &VerifyOptions<'a>,
) -> Result<Verified<'a>> {
    ic_core::module::operational()?;
    let parsed = TimeStampToken::parse(token)?;
    let alg = parsed.tst_info.imprint_algorithm;
    check_imprint_algorithm(alg, options)?;
    let matches = hash_matches(alg, data, parsed.tst_info.hashed_message)?;
    verify_parsed(&parsed, matches, options)
}

/// Verify `token` as a time-stamp over data whose `algorithm` hash is
/// `hashed_message`: for a caller that hashed the data itself.
pub fn verify_imprint<'a>(
    token: &'a [u8],
    algorithm: DigestAlgorithm,
    hashed_message: &[u8],
    options: &VerifyOptions<'a>,
) -> Result<Verified<'a>> {
    ic_core::module::operational()?;
    let parsed = TimeStampToken::parse(token)?;
    ensure!(
        parsed.tst_info.imprint_algorithm == algorithm,
        InvalidParameter,
        "the token's imprint is under another hash"
    );
    check_imprint_algorithm(algorithm, options)?;
    let matches = ic_core::ct::verify(parsed.tst_info.hashed_message, hashed_message);
    verify_parsed(&parsed, matches, options)
}

/// Check the extended key usage RFC 3161 section 2.3 requires of a TSA
/// certificate, given as DER: present once, critical, and
/// `id-kp-timeStamping` alone. See
/// [`Certificate::check_time_stamping_eku`].
pub fn check_time_stamping_eku(cert_der: &[u8]) -> Result<()> {
    Certificate::parse(cert_der)?.check_time_stamping_eku()
}

fn check_imprint_algorithm(alg: DigestAlgorithm, options: &VerifyOptions<'_>) -> Result<()> {
    if let Some(want) = options.imprint_algorithm {
        ensure!(
            want == alg,
            InvalidParameter,
            "the token's imprint is under another hash"
        );
    }
    Ok(())
}

/// Whether `data` hashes to `expected` under `alg`.
fn hash_matches(alg: DigestAlgorithm, data: &[u8], expected: &[u8]) -> Result<bool> {
    Ok(match alg {
        DigestAlgorithm::Sha256 => {
            ic_core::ct::verify(ic_hash::Sha256::digest(data)?.as_ref(), expected)
        }
        DigestAlgorithm::Sha384 => {
            ic_core::ct::verify(ic_hash::Sha384::digest(data)?.as_ref(), expected)
        }
        DigestAlgorithm::Sha512 => {
            ic_core::ct::verify(ic_hash::Sha512::digest(data)?.as_ref(), expected)
        }
        // DigestAlgorithm is non-exhaustive: a hash added there is refused
        // here until it is added.
        #[allow(unreachable_patterns)]
        _ => return Err(err!(Unsupported, "unsupported hash algorithm")),
    })
}

fn verify_parsed<'a>(
    token: &TimeStampToken<'a>,
    imprint_matches: bool,
    options: &VerifyOptions<'a>,
) -> Result<Verified<'a>> {
    let signer = &token.signer;

    // The certificate: the caller's, or the one the token carries.
    let cert = match options.tsa_certificate {
        Some(der) => {
            let cert = Certificate::parse(der)?;
            ensure!(
                signer.sid.matches(&cert)?,
                AuthenticationFailed,
                "the certificate is not the one the token names"
            );
            cert
        }
        None => token.signer_certificate()?.ok_or_else(|| {
            err!(
                InvalidParameter,
                "the token carries no certificate for its signer; pass one"
            )
        })?,
    };

    // ESSCertIDv2: the first identifies the signing certificate.
    let id = match signer.signing_certificate {
        SigningCertificate::V2(id) => id,
        SigningCertificate::V1Only => {
            return Err(err!(
                Unsupported,
                "the token identifies its certificate only by a sha-1 essCertID"
            ))
        }
    };
    ensure!(
        hash_matches(id.hash_algorithm, cert.der, id.cert_hash)?,
        AuthenticationFailed,
        "essCertIDv2 does not identify the certificate"
    );
    if let Some(is) = id.issuer_serial {
        ensure!(
            is.issuer == cert.issuer && is.serial == cert.serial,
            AuthenticationFailed,
            "essCertIDv2 issuer and serial are not the certificate's"
        );
    }

    // The signed attributes speak for this content.
    ensure!(
        signer.content_type == oid::CT_TST_INFO,
        AuthenticationFailed,
        "content-type attribute is not tstinfo"
    );
    ensure!(
        hash_matches(
            signer.digest_algorithm,
            token.tst_info_der,
            signer.message_digest
        )?,
        AuthenticationFailed,
        "message-digest attribute is not the content's hash"
    );

    // The signature, over the attributes as a SET OF (RFC 5652 section 5.4).
    let key = PublicKey::from_spki(cert.spki)?;
    let algorithm = signature_algorithm(signer.signature_algorithm, signer.digest_algorithm, &key)?;
    let mut signed = Vec::from(signer.signed_attrs);
    signed[0] = 0x31;
    crate::verify(algorithm, &key, &signed, signer.signature)?;

    ensure!(
        imprint_matches,
        AuthenticationFailed,
        "the token is not over this data"
    );
    let tst = token.tst_info;
    Ok(Verified {
        gen_time: tst.gen_time,
        serial: tst.serial,
        policy: tst.policy,
        tsa_cert_der: cert.der,
        nonce: tst.nonce,
        accuracy: tst.accuracy,
        imprint_algorithm: tst.imprint_algorithm,
        signature_algorithm: algorithm,
        tst_info: tst,
    })
}

/// The signature algorithm a `SignerInfo` names, with its digest algorithm
/// and the key: one of those in the [module](self) table, or `Unsupported`.
fn signature_algorithm(
    sig: AlgorithmIdentifier<'_>,
    digest: DigestAlgorithm,
    key: &PublicKey<'_>,
) -> Result<SignatureAlgorithm> {
    use DigestAlgorithm as D;
    use SignatureAlgorithm as A;
    let unsupported = || err!(Unsupported, "unsupported time-stamp signature algorithm");
    let none = sig.parameters.is_none();
    let null_or_none = matches!(sig.parameters, None | Some([0x05, 0x00]));
    let id = sig.oid;
    // DigestAlgorithm is non-exhaustive: a hash added there is refused here
    // until it is added.
    let rsa = |d: D| match d {
        D::Sha256 => Ok(A::RsaPkcs1Sha256),
        D::Sha384 => Ok(A::RsaPkcs1Sha384),
        D::Sha512 => Ok(A::RsaPkcs1Sha512),
        #[allow(unreachable_patterns)]
        _ => Err(unsupported()),
    };
    let alg = match key {
        PublicKey::EcP256(_) if id == oid::ECDSA_WITH_SHA256 && none && digest == D::Sha256 => {
            A::EcdsaP256Sha256
        }
        PublicKey::EcP384(_) if id == oid::ECDSA_WITH_SHA384 && none && digest == D::Sha384 => {
            A::EcdsaP384Sha384
        }
        PublicKey::EcP521(_) if id == oid::ECDSA_WITH_SHA512 && none && digest == D::Sha512 => {
            A::EcdsaP521Sha512
        }
        PublicKey::Ed25519(_) if id == oid::ED25519 && none && digest == D::Sha512 => A::Ed25519,
        // RFC 9882 section 2 (parameters absent) and section 3.3 Table 1
        // (suitable digest algorithms when signedAttrs are present).
        PublicKey::MlDsa44(_)
            if id == oid::ML_DSA_44
                && none
                && matches!(digest, D::Sha256 | D::Sha384 | D::Sha512) =>
        {
            A::MlDsa44
        }
        PublicKey::MlDsa65(_)
            if id == oid::ML_DSA_65 && none && matches!(digest, D::Sha384 | D::Sha512) =>
        {
            A::MlDsa65
        }
        PublicKey::MlDsa87(_) if id == oid::ML_DSA_87 && none && digest == D::Sha512 => A::MlDsa87,
        PublicKey::Rsa { .. } if id == oid::RSA_ENCRYPTION && null_or_none => rsa(digest)?,
        PublicKey::Rsa { .. }
            if null_or_none
                && ((id == oid::SHA256_WITH_RSA && digest == D::Sha256)
                    || (id == oid::SHA384_WITH_RSA && digest == D::Sha384)
                    || (id == oid::SHA512_WITH_RSA && digest == D::Sha512)) =>
        {
            rsa(digest)?
        }
        PublicKey::Rsa { .. } if id == oid::RSASSA_PSS => {
            let params = sig.parameters.ok_or_else(unsupported)?;
            ensure!(
                pss_parameters(params)? == digest,
                Unsupported,
                "rsassa-pss hash differs from the digest algorithm"
            );
            match digest {
                D::Sha256 => A::RsaPssSha256,
                D::Sha384 => A::RsaPssSha384,
                D::Sha512 => A::RsaPssSha512,
                #[allow(unreachable_patterns)]
                _ => return Err(unsupported()),
            }
        }
        _ => return Err(unsupported()),
    };
    Ok(alg)
}

/// `RSASSA-PSS-params` (RFC 4055 section 3.1), held to what
/// [`SignatureAlgorithm`]'s PSS variants are: MGF1 over the same hash and a
/// salt as long as it, written out, since the defaults are SHA-1's. Returns
/// the hash.
fn pss_parameters(params: &[u8]) -> Result<DigestAlgorithm> {
    let unsupported = || err!(Unsupported, "unsupported rsassa-pss parameters");
    let mut outer = Reader::new(params);
    let mut p = outer.sequence()?;
    outer.finish()?;
    ensure!(
        p.peek_tag() == Some(0xa0),
        Unsupported,
        "rsassa-pss with sha-1"
    );
    let mut h = p.expect_nested(0xa0)?;
    let hash = AlgorithmIdentifier::read(&mut h)?.digest()?;
    h.finish()?;
    ensure!(
        p.peek_tag() == Some(0xa1),
        Unsupported,
        "rsassa-pss with mgf1-sha-1"
    );
    let mut m = p.expect_nested(0xa1)?;
    let mgf = AlgorithmIdentifier::read(&mut m)?;
    m.finish()?;
    ensure!(
        mgf.oid == oid::MGF1,
        Unsupported,
        "rsassa-pss mask is not mgf1"
    );
    let mut mp = Reader::new(mgf.parameters.ok_or_else(unsupported)?);
    let mgf_hash = AlgorithmIdentifier::read(&mut mp)?.digest()?;
    mp.finish()?;
    ensure!(
        mgf_hash == hash,
        Unsupported,
        "rsassa-pss mgf1 hash differs"
    );
    ensure!(
        p.peek_tag() == Some(0xa2),
        Unsupported,
        "rsassa-pss salt of 20"
    );
    let mut s = p.expect_nested(0xa2)?;
    let salt = s.unsigned_integer_u64()?;
    s.finish()?;
    ensure!(
        salt == hash.output_len() as u64,
        Unsupported,
        "rsassa-pss salt is not the hash length"
    );
    // trailerField DEFAULT 1, and 1 is the only value RFC 4055 allows: DER
    // leaves it out.
    p.finish()?;
    Ok(hash)
}

/// A token `openssl ts -reply` (OpenSSL 3.5.9) issued under a throwaway
/// P-256 TSA with ECDSA-with-SHA-256, carrying its certificate: the `es256`
/// case of `testvectors/rfc3161-tst.json`, from `scripts/gen_tst_vectors.py`.
/// Not a published vector: RFC 3161 publishes no token.
const SELF_TEST_TOKEN: &[u8] = b"3082041106092a864886f70d010702a0820402308203fe020103310f300d060960864801650304020105003081aa060b\
2a864886f70d0109100104a0819a04819730819402010106052a030405063031300d0609608648016503040201050004\
20cca69bb32ed5eedcbb29bfada7c55fe78c5d53c98036684e6de09b50410e0b7c020102181332303236313230383135\
353835332e3532325a300a020101800201f48101640101ff020900e5b25f2c4ab9d248a023a421301f311d301b060355\
04030c1449726f6e43727970746f20545341206573323536a08201e3308201df30820165a00302010202142abd369ea7\
aa80b422c77b3f1f73c1c03481f7a2300a06082a8648ce3d04030230263124302206035504030c1b49726f6e43727970\
746f2052464320333136312074657374204341301e170d3236313230383135353835325a170d33363132303531353538\
35325a301f311d301b06035504030c1449726f6e43727970746f205453412065733235363059301306072a8648ce3d02\
0106082a8648ce3d0301070342000499112760d2dffab895bb7626587edf728c941e24ebdaf83d83b198c14a86ec070f\
5b36da929f2c3fa5858079f2ff06d74b634a2adbfafc0ef5defb815df6d882a3783076300c0603551d130101ff040230\
00300e0603551d0f0101ff04040302078030160603551d250101ff040c300a06082b06010505070308301d0603551d0e\
0416041407139fe6dfcd737ff23166f4f3e2b47e093865e4301f0603551d230418301680149222f0c518d62ad9cd591c\
80a90642ec1e4ba99c300a06082a8648ce3d040302036800306502303d1a8d8fcfcbceab2db60e7a89060c190e8f522f\
e3e389dc2357814aca75dc4c366825fd14fe12b50554e4db8af243e4023100fdd6e75337ea21e349661c69525a9211d5\
6e511f8daedf98ed4a85c4c78871ecee5945bd9a51f2eaeb377935cf19192e318201523082014e020101303e30263124\
302206035504030c1b49726f6e43727970746f205246432033313631207465737420434102142abd369ea7aa80b422c7\
7b3f1f73c1c03481f7a2300d06096086480165030402010500a081a4301a06092a864886f70d010903310d060b2a8648\
86f70d0109100104301c06092a864886f70d010905310f170d3236313230383135353835335a302f06092a864886f70d\
0109043122042090946de77b92cb6ac226b2ab084a1eafe6d2374f500535e1e2416932aa7cfe6f3037060b2a864886f7\
0d010910022f312830263024302204204396635d58f5349b979bc32f5ad574d2060df7a23be48040ad49ef1e75850652\
300a06082a8648ce3d0403020447304502206e2cfd5350dafa48ac5056607ea75280f2d3b507cb68d87e959f6ddf5c3d\
6cb5022100cb2a11094aafb1a07720df225768095d72dc3df79213cdcd96eaa0481969d503";

/// The data [`SELF_TEST_TOKEN`] stamps.
const SELF_TEST_DATA: &[u8] = b"IronCrypto RFC 3161 vector: es256";

/// The known-answer test: a token OpenSSL issued must verify over its data
/// with the `genTime`, serial number and policy OpenSSL reported, and must
/// not over other data.
///
/// ECDSA signs with a fresh nonce, so a token cannot be reproduced; what this
/// checks is the reading of the token and every check [`verify`] makes, all
/// of which the token passes only if each is right.
pub fn self_test() -> Result<()> {
    let mut buf = [0u8; SELF_TEST_TOKEN.len() / 2];
    ic_core::codec::hex_decode(SELF_TEST_TOKEN, &mut buf)?;
    let token = &buf[..];
    let ok = verify(token, SELF_TEST_DATA, &VerifyOptions::default()).is_ok_and(|v| {
        v.gen_time.as_str() == "20261208155853.522Z"
            && v.serial == [0x02]
            && v.policy == [0x2a, 0x03, 0x04, 0x05, 0x06]
            && v.signature_algorithm == SignatureAlgorithm::EcdsaP256Sha256
    });
    ensure!(ok, SelfTestFailed, "rfc3161-tst");
    ensure!(
        verify(token, b"", &VerifyOptions::default()).is_err(),
        SelfTestFailed,
        "rfc3161-tst"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
