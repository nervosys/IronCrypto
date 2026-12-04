//! The hybrid TLS 1.3 key exchanges of RFC 10024: SecP384r1MLKEM1024,
//! X25519MLKEM768 and SecP256r1MLKEM768.
//!
//! Each pairs ML-KEM with an elliptic-curve exchange, and the TLS 1.3 key
//! schedule takes both secrets, so the session key stays secret while either
//! half does. ML-KEM is never offered alone: that is lattice cryptography
//! alone, which the ontology's `no-lattice-alone` rule refuses.
//!
//! The three groups differ in more than their parameters. RFC 10024 §4 puts the
//! curve first in both shares and in the secret for the two NIST curves, and
//! ML-KEM first in all three for X25519MLKEM768, "due to historical reasons".
//! [`Layout::KEM_FIRST`] carries that difference, and the tests below check
//! each group's order against the RFC's words rather than against that
//! constant, so flipping it fails them.
//!
//! RFC 10024 publishes no test vectors. The order is checked with test-double
//! KEMs whose outputs are distinct constant bytes, so where each part lands is
//! visible; the real ML-KEM is exercised in `tests/handshake.rs`.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;
use core::marker::PhantomData;

#[cfg(not(ic_approved_only))]
use crate::kx::X25519;
use crate::kx::{SECP256R1, SECP384R1};
use ic_core::traits::{MlKem1024, MlKem768, RandomSource};
use ic_core::{ErrorKind, Zeroizing};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const KEM_SECRET_LEN: usize = 32;
const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// An ML-KEM parameter set, at the sizes FIPS 203 tabulates for it.
///
/// Slices rather than arrays, so one exchange serves both parameter sets. The
/// adapters below convert to the fixed-size arrays of the `ic_core` traits,
/// and every length handed to them was fixed here first.
pub(crate) trait Kem: 'static {
    /// The name used in errors.
    const LABEL: &'static str;
    /// Encapsulation key bytes.
    const EK_LEN: usize;
    /// Decapsulation key bytes.
    const DK_LEN: usize;
    /// Ciphertext bytes.
    const CT_LEN: usize;

    fn keygen(rng: &mut dyn RandomSource, ek: &mut [u8], dk: &mut [u8]) -> ic_core::Result<()>;
    fn encapsulate(
        rng: &mut dyn RandomSource,
        ek: &[u8],
        ct: &mut [u8],
        secret: &mut [u8; KEM_SECRET_LEN],
    ) -> ic_core::Result<()>;
    fn decapsulate(dk: &[u8], ct: &[u8], secret: &mut [u8; KEM_SECRET_LEN]) -> ic_core::Result<()>;
}

fn wrong_length() -> ic_core::Error {
    ic_core::Error::new(
        ErrorKind::InvalidLength,
        "ml-kem buffer has the wrong length",
    )
}

/// ML-KEM-1024 through the application's [`MlKem1024`] backend.
pub(crate) struct Kem1024<K>(PhantomData<fn() -> K>);

impl<K: MlKem1024 + 'static> Kem for Kem1024<K> {
    const LABEL: &'static str = "ML-KEM-1024";
    const EK_LEN: usize = 1568;
    const DK_LEN: usize = 3168;
    const CT_LEN: usize = 1568;

    fn keygen(rng: &mut dyn RandomSource, ek: &mut [u8], dk: &mut [u8]) -> ic_core::Result<()> {
        K::keygen(
            rng,
            ek.try_into().map_err(|_| wrong_length())?,
            dk.try_into().map_err(|_| wrong_length())?,
        )
    }

    fn encapsulate(
        rng: &mut dyn RandomSource,
        ek: &[u8],
        ct: &mut [u8],
        secret: &mut [u8; KEM_SECRET_LEN],
    ) -> ic_core::Result<()> {
        K::encapsulate(
            rng,
            ek.try_into().map_err(|_| wrong_length())?,
            ct.try_into().map_err(|_| wrong_length())?,
            secret,
        )
    }

    fn decapsulate(dk: &[u8], ct: &[u8], secret: &mut [u8; KEM_SECRET_LEN]) -> ic_core::Result<()> {
        K::decapsulate(
            dk.try_into().map_err(|_| wrong_length())?,
            ct.try_into().map_err(|_| wrong_length())?,
            secret,
        )
    }
}

/// ML-KEM-768 through the application's [`MlKem768`] backend.
pub(crate) struct Kem768<K>(PhantomData<fn() -> K>);

impl<K: MlKem768 + 'static> Kem for Kem768<K> {
    const LABEL: &'static str = "ML-KEM-768";
    const EK_LEN: usize = 1184;
    const DK_LEN: usize = 2400;
    const CT_LEN: usize = 1088;

    fn keygen(rng: &mut dyn RandomSource, ek: &mut [u8], dk: &mut [u8]) -> ic_core::Result<()> {
        K::keygen(
            rng,
            ek.try_into().map_err(|_| wrong_length())?,
            dk.try_into().map_err(|_| wrong_length())?,
        )
    }

    fn encapsulate(
        rng: &mut dyn RandomSource,
        ek: &[u8],
        ct: &mut [u8],
        secret: &mut [u8; KEM_SECRET_LEN],
    ) -> ic_core::Result<()> {
        K::encapsulate(
            rng,
            ek.try_into().map_err(|_| wrong_length())?,
            ct.try_into().map_err(|_| wrong_length())?,
            secret,
        )
    }

    fn decapsulate(dk: &[u8], ct: &[u8], secret: &mut [u8; KEM_SECRET_LEN]) -> ic_core::Result<()> {
        K::decapsulate(
            dk.try_into().map_err(|_| wrong_length())?,
            ct.try_into().map_err(|_| wrong_length())?,
            secret,
        )
    }
}

/// The classical half.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Classical {
    #[cfg(not(ic_approved_only))]
    X25519,
    P256,
    P384,
}

impl Classical {
    fn group(self) -> &'static dyn SupportedKxGroup {
        match self {
            #[cfg(not(ic_approved_only))]
            Self::X25519 => &X25519,
            Self::P256 => &SECP256R1,
            Self::P384 => &SECP384R1,
        }
    }

    /// The share: 32 bytes for X25519, and for the NIST curves the
    /// uncompressed point RFC 10024 §4.1 requires.
    fn share_len(self) -> usize {
        match self {
            #[cfg(not(ic_approved_only))]
            Self::X25519 => 32,
            Self::P256 => 65,
            Self::P384 => 97,
        }
    }

    /// Whether the share is an uncompressed SEC 1 point, led by 0x04.
    fn is_point(self) -> bool {
        match self {
            #[cfg(not(ic_approved_only))]
            Self::X25519 => false,
            Self::P256 | Self::P384 => true,
        }
    }
}

/// How one RFC 10024 group lays out its shares and secret.
pub(crate) trait Layout: 'static {
    /// The `NamedGroup` codepoint, RFC 10024 §7.
    const CODEPOINT: u16;
    /// The group's name, for debug output.
    const NAME: &'static str;
    /// The classical half.
    const CLASSICAL: Classical;
    /// Whether ML-KEM's part comes first, in both shares and in the secret.
    const KEM_FIRST: bool;
}

/// SecP384r1MLKEM1024, codepoint 0x11ED (RFC 10024 §7.3). The curve first.
pub(crate) struct SecP384r1MlKem1024;

impl Layout for SecP384r1MlKem1024 {
    const CODEPOINT: u16 = 0x11ed;
    const NAME: &'static str = "SecP384r1MLKEM1024";
    const CLASSICAL: Classical = Classical::P384;
    const KEM_FIRST: bool = false;
}

/// X25519MLKEM768, codepoint 0x11EC (RFC 10024 §7.1). ML-KEM first.
#[cfg(not(ic_approved_only))]
pub(crate) struct X25519MlKem768;

#[cfg(not(ic_approved_only))]
impl Layout for X25519MlKem768 {
    const CODEPOINT: u16 = 0x11ec;
    const NAME: &'static str = "X25519MLKEM768";
    const CLASSICAL: Classical = Classical::X25519;
    const KEM_FIRST: bool = true;
}

/// SecP256r1MLKEM768, codepoint 0x11EB (RFC 10024 §7.2). The curve first.
pub(crate) struct SecP256r1MlKem768;

impl Layout for SecP256r1MlKem768 {
    const CODEPOINT: u16 = 0x11eb;
    const NAME: &'static str = "SecP256r1MLKEM768";
    const CLASSICAL: Classical = Classical::P256;
    const KEM_FIRST: bool = false;
}

/// The group `L` over the KEM `Q`, as rustls takes it.
pub(crate) fn group<Q: Kem, L: Layout>() -> &'static dyn SupportedKxGroup {
    &HybridGroup::<Q, L>(PhantomData)
}

pub(crate) struct HybridGroup<Q, L>(PhantomData<fn() -> (Q, L)>);

/// The default provider's groups, over this workspace's ML-KEM, as statics so
/// that `crate::default_kx_groups` can be a `&'static` slice.
pub(crate) static DEFAULT_SECP384R1_MLKEM1024: HybridGroup<
    Kem1024<ic_mlkem::MlKem1024>,
    SecP384r1MlKem1024,
> = HybridGroup(PhantomData);
/// X25519MLKEM768 over this workspace's ML-KEM-768.
#[cfg(not(ic_approved_only))]
pub(crate) static DEFAULT_X25519_MLKEM768: HybridGroup<Kem768<ic_mlkem::MlKem768>, X25519MlKem768> =
    HybridGroup(PhantomData);
/// SecP256r1MLKEM768 over this workspace's ML-KEM-768.
pub(crate) static DEFAULT_SECP256R1_MLKEM768: HybridGroup<
    Kem768<ic_mlkem::MlKem768>,
    SecP256r1MlKem768,
> = HybridGroup(PhantomData);

impl<Q, L: Layout> core::fmt::Debug for HybridGroup<Q, L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(L::NAME)
    }
}

impl<Q: Kem, L: Layout> SupportedKxGroup for HybridGroup<Q, L> {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        if !crate::agility::allowed(crate::agility::group_ids(self.name())) {
            return Err(crate::agility::refused(L::NAME));
        }
        let mut encapsulation_key = alloc::vec![0u8; Q::EK_LEN];
        let mut decapsulation_key = Zeroizing::new(alloc::vec![0u8; Q::DK_LEN]);
        Q::keygen(
            &mut kem_rng::<Q>()?,
            &mut encapsulation_key,
            &mut decapsulation_key,
        )
        .map_err(|_| Error::General(format!("{} key generation failed", Q::LABEL)))?;
        let ecdhe = L::CLASSICAL.group().start()?;
        let share = encode::<L>(ecdhe.pub_key(), &encapsulation_key);
        Ok(Box::new(HybridExchange::<Q, L> {
            ecdhe,
            decapsulation_key,
            share,
            kem: PhantomData,
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if !crate::agility::allowed(crate::agility::group_ids(self.name())) {
            return Err(crate::agility::refused(L::NAME));
        }
        let (peer_classical, encapsulation_key) = split::<L>(peer, Q::EK_LEN)?;
        let ecdhe = L::CLASSICAL.group().start()?;
        let mut ciphertext = alloc::vec![0u8; Q::CT_LEN];
        let mut kem_secret = Zeroizing::new([0u8; KEM_SECRET_LEN]);
        // A noncanonical public key fails the FIPS 203 §7.2 encapsulation
        // key check and is a peer error, which RFC 10024 §4.2 answers with
        // illegal_parameter. Entropy and module errors are local.
        Q::encapsulate(
            &mut kem_rng::<Q>()?,
            encapsulation_key,
            &mut ciphertext,
            &mut kem_secret,
        )
        .map_err(|error| match error.kind() {
            ErrorKind::InvalidParameter
            | ErrorKind::InvalidLength
            | ErrorKind::MalformedEncoding => INVALID_SHARE,
            _ => Error::General(format!("{} encapsulation failed", Q::LABEL)),
        })?;
        let pub_key = encode::<L>(ecdhe.pub_key(), &ciphertext);
        let ecdhe_secret = ecdhe.complete(peer_classical)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: combine::<L>(&ecdhe_secret, &kem_secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(L::CODEPOINT)
    }

    /// Always false: rustls is asking about a certificate, and IronCrypto
    /// holds none.
    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct HybridExchange<Q, L> {
    ecdhe: Box<dyn ActiveKeyExchange>,
    decapsulation_key: Zeroizing<Vec<u8>>,
    share: Vec<u8>,
    kem: PhantomData<fn() -> (Q, L)>,
}

impl<Q: Kem, L: Layout> ActiveKeyExchange for HybridExchange<Q, L> {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (peer_classical, ciphertext) = split::<L>(peer, Q::CT_LEN)?;
        let ecdhe_secret = self.ecdhe.complete(peer_classical)?;
        let mut kem_secret = Zeroizing::new([0u8; KEM_SECRET_LEN]);
        // A correctly sized ciphertext always yields a KEM secret under
        // implicit rejection. A local decapsulation error aborts the exchange.
        Q::decapsulate(&self.decapsulation_key, ciphertext, &mut kem_secret)
            .map_err(|_| Error::General(format!("{} decapsulation failed", Q::LABEL)))?;
        Ok(combine::<L>(&ecdhe_secret, &kem_secret))
    }

    fn complete_hybrid_component(self: Box<Self>, _peer: &[u8]) -> Result<SharedSecret, Error> {
        Err(INVALID_SHARE)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(L::CODEPOINT)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

fn kem_rng<Q: Kem>() -> Result<ic_drbg::Rng, Error> {
    ic_drbg::Rng::from_os()
        .map_err(|_| Error::General(format!("{} entropy source failed", Q::LABEL)))
}

/// Split a peer's share into its classical part and its ML-KEM part, which is
/// `kem_len` bytes: an encapsulation key from a client, a ciphertext from a
/// server. Anything but the exact length is the peer's error.
fn split<L: Layout>(share: &[u8], kem_len: usize) -> Result<(&[u8], &[u8]), Error> {
    let classical_len = L::CLASSICAL.share_len();
    if share.len() != classical_len + kem_len {
        return Err(INVALID_SHARE);
    }
    let (classical, kem) = if L::KEM_FIRST {
        let (kem, classical) = share.split_at(kem_len);
        (classical, kem)
    } else {
        share.split_at(classical_len)
    };
    // RFC 10024 §4.1 requires the uncompressed point representation.
    if L::CLASSICAL.is_point() && classical.first() != Some(&0x04) {
        return Err(INVALID_SHARE);
    }
    Ok((classical, kem))
}

/// Our share: the classical part and the ML-KEM part in the group's order.
fn encode<L: Layout>(classical: &[u8], kem: &[u8]) -> Vec<u8> {
    let mut share = Vec::with_capacity(classical.len() + kem.len());
    if L::KEM_FIRST {
        share.extend_from_slice(kem);
        share.extend_from_slice(classical);
    } else {
        share.extend_from_slice(classical);
        share.extend_from_slice(kem);
    }
    share
}

/// The secret, RFC 10024 §4.3: the two shared secrets concatenated in the
/// group's order. rustls runs it through the TLS 1.3 key schedule, which
/// binds the transcript.
fn combine<L: Layout>(ecdhe: &SharedSecret, kem: &[u8; KEM_SECRET_LEN]) -> SharedSecret {
    let ecdhe = ecdhe.secret_bytes();
    let mut secret = Zeroizing::new(Vec::with_capacity(ecdhe.len() + KEM_SECRET_LEN));
    if L::KEM_FIRST {
        secret.extend_from_slice(kem);
        secret.extend_from_slice(ecdhe);
    } else {
        secret.extend_from_slice(ecdhe);
        secret.extend_from_slice(kem);
    }
    SharedSecret::from(&secret[..])
}

#[cfg(test)]
pub(crate) mod doubles {
    //! Test doubles with distinct bytes for each KEM output, so that the wire
    //! order of RFC 10024 can be observed independently of the KEM. The
    //! encapsulation key, ciphertext, secret and implicit-rejection secret are
    //! four different bytes, and different again between the two sizes.

    use ic_core::traits::{Algorithm, MlKem1024, MlKem768, RandomSource};
    use ic_core::ErrorKind;

    pub(crate) struct TestKem1024;

    impl Algorithm for TestKem1024 {
        const ID: &'static str = "ml-kem-1024";
        const NAME: &'static str = "ML-KEM-1024 test double";
    }

    impl MlKem1024 for TestKem1024 {
        fn keygen(
            _: &mut dyn RandomSource,
            encapsulation_key: &mut [u8; 1568],
            _: &mut [u8; 3168],
        ) -> ic_core::Result<()> {
            encapsulation_key.fill(0x42);
            Ok(())
        }

        fn encapsulate(
            _: &mut dyn RandomSource,
            encapsulation_key: &[u8; 1568],
            ciphertext: &mut [u8; 1568],
            secret: &mut [u8; 32],
        ) -> ic_core::Result<()> {
            if encapsulation_key != &[0x42; 1568] {
                return Err(ic_core::Error::new(ErrorKind::InvalidParameter, "test key"));
            }
            ciphertext.fill(0x64);
            secret.fill(0x31);
            Ok(())
        }

        fn decapsulate(
            _: &[u8; 3168],
            ciphertext: &[u8; 1568],
            secret: &mut [u8; 32],
        ) -> ic_core::Result<()> {
            secret.fill(if ciphertext == &[0x64; 1568] {
                0x31
            } else {
                0x77
            });
            Ok(())
        }
    }

    pub(crate) struct TestKem768;

    impl Algorithm for TestKem768 {
        const ID: &'static str = "ml-kem-768";
        const NAME: &'static str = "ML-KEM-768 test double";
    }

    impl MlKem768 for TestKem768 {
        fn keygen(
            _: &mut dyn RandomSource,
            encapsulation_key: &mut [u8; 1184],
            _: &mut [u8; 2400],
        ) -> ic_core::Result<()> {
            encapsulation_key.fill(0x52);
            Ok(())
        }

        fn encapsulate(
            _: &mut dyn RandomSource,
            encapsulation_key: &[u8; 1184],
            ciphertext: &mut [u8; 1088],
            secret: &mut [u8; 32],
        ) -> ic_core::Result<()> {
            if encapsulation_key != &[0x52; 1184] {
                return Err(ic_core::Error::new(ErrorKind::InvalidParameter, "test key"));
            }
            ciphertext.fill(0x74);
            secret.fill(0x41);
            Ok(())
        }

        fn decapsulate(
            _: &[u8; 2400],
            ciphertext: &[u8; 1088],
            secret: &mut [u8; 32],
        ) -> ic_core::Result<()> {
            secret.fill(if ciphertext == &[0x74; 1088] {
                0x41
            } else {
                0x87
            });
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::doubles::{TestKem1024, TestKem768};
    use super::*;

    /// What RFC 10024 says about one group, written out here rather than read
    /// from its [`Layout`], so that a wrong layout fails against it.
    struct Rfc {
        group: &'static dyn SupportedKxGroup,
        classical: &'static dyn SupportedKxGroup,
        codepoint: u16,
        /// §4.1-§4.3: whether ML-KEM's part leads the shares and the secret.
        kem_first: bool,
        /// The client and server shares' sizes, §4.1 and §4.2.
        client_share_len: usize,
        server_share_len: usize,
        /// The secret's size, §4.3.
        secret_len: usize,
        /// The test double's encapsulation key and ciphertext bytes, with the
        /// ML-KEM part's size; its secret; its implicit-rejection secret.
        ek: (u8, usize),
        ct: (u8, usize),
        ss: u8,
        rejected: u8,
    }

    fn secp384r1_mlkem1024() -> Rfc {
        Rfc {
            group: group::<Kem1024<TestKem1024>, SecP384r1MlKem1024>(),
            classical: &SECP384R1,
            codepoint: 0x11ed,
            kem_first: false,
            client_share_len: 1665,
            server_share_len: 1665,
            secret_len: 80,
            ek: (0x42, 1568),
            ct: (0x64, 1568),
            ss: 0x31,
            rejected: 0x77,
        }
    }

    #[cfg(not(ic_approved_only))]
    fn x25519_mlkem768() -> Rfc {
        Rfc {
            group: group::<Kem768<TestKem768>, X25519MlKem768>(),
            classical: &X25519,
            codepoint: 0x11ec,
            kem_first: true,
            client_share_len: 1216,
            server_share_len: 1120,
            secret_len: 64,
            ek: (0x52, 1184),
            ct: (0x74, 1088),
            ss: 0x41,
            rejected: 0x87,
        }
    }

    fn secp256r1_mlkem768() -> Rfc {
        Rfc {
            group: group::<Kem768<TestKem768>, SecP256r1MlKem768>(),
            classical: &SECP256R1,
            codepoint: 0x11eb,
            kem_first: false,
            client_share_len: 1249,
            server_share_len: 1153,
            secret_len: 64,
            ek: (0x52, 1184),
            ct: (0x74, 1088),
            ss: 0x41,
            rejected: 0x87,
        }
    }

    fn every_group() -> Vec<Rfc> {
        alloc::vec![
            secp384r1_mlkem1024(),
            #[cfg(not(ic_approved_only))]
            x25519_mlkem768(),
            secp256r1_mlkem768(),
        ]
    }

    /// Assemble a share in the RFC's order from its two parts.
    fn rfc_share(rfc: &Rfc, classical: &[u8], kem: &[u8]) -> Vec<u8> {
        if rfc.kem_first {
            [kem, classical].concat()
        } else {
            [classical, kem].concat()
        }
    }

    /// Take a share apart in the RFC's order: (classical, kem).
    fn rfc_split<'a>(rfc: &Rfc, share: &'a [u8], kem_len: usize) -> (&'a [u8], &'a [u8]) {
        if rfc.kem_first {
            let (kem, classical) = share.split_at(kem_len);
            (classical, kem)
        } else {
            share.split_at(share.len() - kem_len)
        }
    }

    /// The secret the RFC says both sides reach.
    fn rfc_secret(rfc: &Rfc, ecdhe: &[u8], kem: u8) -> Vec<u8> {
        let kem = [kem; 32];
        if rfc.kem_first {
            [&kem[..], ecdhe].concat()
        } else {
            [ecdhe, &kem[..]].concat()
        }
    }

    #[test]
    fn each_group_has_its_rfc_10024_codepoint_and_is_tls13_only() {
        let groups = every_group();
        assert_eq!(groups.len(), if cfg!(ic_approved_only) { 2 } else { 3 });
        for rfc in groups {
            let group = rfc.group;
            assert_eq!(u16::from(group.name()), rfc.codepoint, "{group:?}");
            assert!(!group.fips());
            assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));
            assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
            assert!(group.ffdhe_group().is_none());
            let exchange = group.start().unwrap();
            assert!(exchange.hybrid_component().is_none());
            assert_eq!(u16::from(exchange.group()), rfc.codepoint);
        }
        // rustls names two of the three itself and carries the third as
        // Unknown. Either way the codepoint on the wire is the same.
        #[cfg(not(ic_approved_only))]
        assert_eq!(x25519_mlkem768().group.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(
            secp256r1_mlkem768().group.name(),
            NamedGroup::secp256r1MLKEM768
        );
    }

    /// The server's share and secret, given a client share the test built in
    /// the RFC's order.
    #[test]
    fn the_server_share_and_secret_have_the_rfc_10024_order() {
        for rfc in every_group() {
            let name = format!("{:?}", rfc.group);
            let classical_peer = rfc.classical.start().unwrap();
            let client_share = rfc_share(
                &rfc,
                classical_peer.pub_key(),
                &alloc::vec![rfc.ek.0; rfc.ek.1],
            );
            assert_eq!(client_share.len(), rfc.client_share_len, "{name}");

            let reply = rfc.group.start_and_complete(&client_share).unwrap();
            assert_eq!(u16::from(reply.group), rfc.codepoint, "{name}");
            assert_eq!(reply.pub_key.len(), rfc.server_share_len, "{name}");
            let (server_classical, ciphertext) = rfc_split(&rfc, &reply.pub_key, rfc.ct.1);
            assert_eq!(ciphertext, &alloc::vec![rfc.ct.0; rfc.ct.1][..], "{name}");

            let expected = classical_peer.complete(server_classical).unwrap();
            let secret = reply.secret.secret_bytes();
            assert_eq!(secret.len(), rfc.secret_len, "{name}");
            assert_eq!(
                secret,
                &rfc_secret(&rfc, expected.secret_bytes(), rfc.ss)[..],
                "{name}"
            );
        }
    }

    /// The client's share and secret, given a server share the test built in
    /// the RFC's order; and the implicit-rejection secret is passed on.
    #[test]
    fn the_client_share_and_secret_have_the_rfc_10024_order() {
        for rfc in every_group() {
            let name = format!("{:?}", rfc.group);
            let client = rfc.group.start().unwrap();
            let client_share = client.pub_key().to_vec();
            assert_eq!(client_share.len(), rfc.client_share_len, "{name}");
            let (client_classical, encapsulation_key) = rfc_split(&rfc, &client_share, rfc.ek.1);
            assert_eq!(
                encapsulation_key,
                &alloc::vec![rfc.ek.0; rfc.ek.1][..],
                "{name}"
            );

            let server = rfc.classical.start().unwrap();
            let server_point = server.pub_key().to_vec();
            let server_share = rfc_share(&rfc, &server_point, &alloc::vec![rfc.ct.0; rfc.ct.1]);
            assert_eq!(server_share.len(), rfc.server_share_len, "{name}");
            let expected = server.complete(client_classical).unwrap();
            let secret = client.complete(&server_share).unwrap();
            assert_eq!(
                secret.secret_bytes(),
                &rfc_secret(&rfc, expected.secret_bytes(), rfc.ss)[..],
                "{name}"
            );

            // One ciphertext byte changed: the secret is the one implicit
            // rejection produced, passed on rather than refused.
            let last_kem_byte = if rfc.kem_first {
                rfc.ct.1 - 1
            } else {
                rfc.server_share_len - 1
            };
            let client = rfc.group.start().unwrap();
            let (client_classical, _) = rfc_split(&rfc, client.pub_key(), rfc.ek.1);
            let server = rfc.classical.start().unwrap();
            let point = server.pub_key().to_vec();
            let mut tampered = rfc_share(&rfc, &point, &alloc::vec![rfc.ct.0; rfc.ct.1]);
            tampered[last_kem_byte] ^= 1;
            let expected = server.complete(client_classical).unwrap();
            let rejected = client.complete(&tampered).unwrap();
            assert_eq!(
                rejected.secret_bytes(),
                &rfc_secret(&rfc, expected.secret_bytes(), rfc.rejected)[..],
                "{name}"
            );
        }
    }

    #[test]
    fn malformed_shares_are_peer_errors() {
        for rfc in every_group() {
            let name = format!("{:?}", rfc.group);
            let group = rfc.group;
            let good = group.start().unwrap().pub_key().to_vec();

            // An encapsulation key the KEM refuses.
            let mut share = good.clone();
            let kem_byte = if rfc.kem_first { 0 } else { share.len() - 1 };
            share[kem_byte] ^= 1;
            assert!(
                matches!(group.start_and_complete(&share), Err(INVALID_SHARE)),
                "{name}"
            );

            // One byte short, one byte long, and empty, each way.
            let long = [&good[..], &[0]].concat();
            for bad in [&good[..good.len() - 1], &long[..], &[][..]] {
                assert!(
                    matches!(group.start_and_complete(bad), Err(INVALID_SHARE)),
                    "{name}"
                );
                assert!(
                    matches!(group.start().unwrap().complete(bad), Err(INVALID_SHARE)),
                    "{name}"
                );
            }

            // A server share whose classical part is all zero: a low-order
            // X25519 point, or no point at all on a NIST curve.
            let classical_len = rfc.classical.start().unwrap().pub_key().len();
            let server_share = rfc_share(
                &rfc,
                &alloc::vec![0u8; classical_len],
                &alloc::vec![rfc.ct.0; rfc.ct.1],
            );
            assert!(
                matches!(
                    group.start().unwrap().complete(&server_share),
                    Err(INVALID_SHARE)
                ),
                "{name}: an all-zero classical share was accepted"
            );
        }

        // A compressed-point marker on the NIST curves.
        for rfc in [secp384r1_mlkem1024(), secp256r1_mlkem768()] {
            let mut share = rfc.group.start().unwrap().pub_key().to_vec();
            share[0] = 0x02;
            assert!(matches!(
                rfc.group.start_and_complete(&share),
                Err(INVALID_SHARE)
            ));
        }
    }
}
