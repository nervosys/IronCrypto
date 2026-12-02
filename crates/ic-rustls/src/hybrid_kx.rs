//! SecP384r1MLKEM1024, the hybrid TLS 1.3 key exchange in RFC 10024.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::marker::PhantomData;

use ic_core::traits::MlKem1024;
use ic_core::{ErrorKind, Zeroizing};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

use crate::kx::SECP384R1;

const POINT_LEN: usize = 97;
const ECDHE_SECRET_LEN: usize = 48;
const KEM_ENCAPSULATION_KEY_LEN: usize = 1568;
const KEM_DECAPSULATION_KEY_LEN: usize = 3168;
const KEM_CIPHERTEXT_LEN: usize = 1568;
const KEM_SECRET_LEN: usize = 32;
const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

pub(crate) fn group<K: MlKem1024 + 'static>() -> &'static dyn SupportedKxGroup {
    &HybridGroup::<K>(PhantomData)
}

struct HybridGroup<K>(PhantomData<fn() -> K>);

impl<K> core::fmt::Debug for HybridGroup<K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecP384r1MLKEM1024")
    }
}

impl<K: MlKem1024 + 'static> SupportedKxGroup for HybridGroup<K> {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut encapsulation_key = [0u8; KEM_ENCAPSULATION_KEY_LEN];
        let mut decapsulation_key = Zeroizing::new([0u8; KEM_DECAPSULATION_KEY_LEN]);
        K::keygen(
            &mut kem_rng()?,
            &mut encapsulation_key,
            &mut decapsulation_key,
        )
        .map_err(|_| Error::General("ML-KEM-1024 key generation failed".into()))?;
        let ecdhe = SECP384R1.start()?;
        let share = encode_share(ecdhe.pub_key(), &encapsulation_key);
        Ok(Box::new(HybridExchange::<K> {
            ecdhe,
            decapsulation_key,
            share,
            kem: PhantomData,
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (peer_point, encapsulation_key) = split_share::<KEM_ENCAPSULATION_KEY_LEN>(peer)?;
        let ecdhe = SECP384R1.start()?;
        let mut ciphertext = [0u8; KEM_CIPHERTEXT_LEN];
        let mut kem_secret = Zeroizing::new([0u8; KEM_SECRET_LEN]);
        // A noncanonical public key fails the FIPS 203 §7.2 encapsulation
        // key check and is a peer error. Entropy and module errors are local.
        K::encapsulate(
            &mut kem_rng()?,
            encapsulation_key,
            &mut ciphertext,
            &mut kem_secret,
        )
        .map_err(|error| match error.kind() {
            ErrorKind::InvalidParameter
            | ErrorKind::InvalidLength
            | ErrorKind::MalformedEncoding => INVALID_SHARE,
            _ => Error::General("ML-KEM-1024 encapsulation failed".into()),
        })?;
        let pub_key = encode_share(ecdhe.pub_key(), &ciphertext);
        let ecdhe_secret = ecdhe.complete(peer_point)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: combine(&ecdhe_secret, &kem_secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        group_name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct HybridExchange<K> {
    ecdhe: Box<dyn ActiveKeyExchange>,
    decapsulation_key: Zeroizing<[u8; KEM_DECAPSULATION_KEY_LEN]>,
    share: Vec<u8>,
    kem: PhantomData<fn() -> K>,
}

impl<K: MlKem1024> ActiveKeyExchange for HybridExchange<K> {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (peer_point, ciphertext) = split_share::<KEM_CIPHERTEXT_LEN>(peer)?;
        let ecdhe_secret = self.ecdhe.complete(peer_point)?;
        let mut kem_secret = Zeroizing::new([0u8; KEM_SECRET_LEN]);
        // A correctly sized ciphertext always yields a KEM secret under
        // implicit rejection. A local decapsulation error aborts the exchange.
        K::decapsulate(&self.decapsulation_key, ciphertext, &mut kem_secret)
            .map_err(|_| Error::General("ML-KEM-1024 decapsulation failed".into()))?;
        Ok(combine(&ecdhe_secret, &kem_secret))
    }

    fn complete_hybrid_component(self: Box<Self>, _peer: &[u8]) -> Result<SharedSecret, Error> {
        Err(INVALID_SHARE)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        group_name()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

fn kem_rng() -> Result<ic_drbg::Rng, Error> {
    ic_drbg::Rng::from_os().map_err(|_| Error::General("ML-KEM-1024 entropy source failed".into()))
}

fn group_name() -> NamedGroup {
    // RFC 10024 §7.3. rustls 0.23.47 round-trips this as Unknown(0x11ed).
    NamedGroup::from(0x11ed)
}

fn split_share<const KEM_LEN: usize>(share: &[u8]) -> Result<(&[u8], &[u8; KEM_LEN]), Error> {
    let (point, kem) = share.split_at_checked(POINT_LEN).ok_or(INVALID_SHARE)?;
    // RFC 10024 §§4.1–4.2 require the uncompressed point representation.
    if point[0] != 0x04 {
        return Err(INVALID_SHARE);
    }
    Ok((point, kem.try_into().map_err(|_| INVALID_SHARE)?))
}

fn encode_share(point: &[u8], kem: &[u8]) -> Vec<u8> {
    let mut share = Vec::with_capacity(POINT_LEN + kem.len());
    share.extend_from_slice(point);
    share.extend_from_slice(kem);
    share
}

fn combine(ecdhe: &SharedSecret, kem: &[u8; KEM_SECRET_LEN]) -> SharedSecret {
    // RFC 10024 §4.3 places ECDHE first. Rustls runs the concatenation
    // through the TLS 1.3 HKDF key schedule, which binds the transcript.
    let mut secret = Zeroizing::new([0u8; ECDHE_SECRET_LEN + KEM_SECRET_LEN]);
    secret[..ECDHE_SECRET_LEN].copy_from_slice(ecdhe.secret_bytes());
    secret[ECDHE_SECRET_LEN..].copy_from_slice(kem);
    SharedSecret::from(&secret[..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::traits::{Algorithm, RandomSource};

    // A test double with distinct bytes for the three KEM outputs. RFC 10024
    // wire ordering can be observed independently of the KEM implementation.
    struct TestKem;

    impl Algorithm for TestKem {
        const ID: &'static str = "ml-kem-1024";
        const NAME: &'static str = "ML-KEM-1024 test double";
    }

    impl MlKem1024 for TestKem {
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

    #[test]
    fn the_provider_offers_only_the_rfc_10024_hybrid_in_tls13() {
        let provider = crate::arc_post_quantum_provider::<TestKem>();
        assert_eq!(provider.kx_groups.len(), 1);
        let group = provider.kx_groups[0];
        assert_eq!(u16::from(group.name()), 0x11ed);
        assert!(!group.fips());
        assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(group.start().unwrap().hybrid_component().is_none());
        assert!(provider
            .cipher_suites
            .iter()
            .all(|suite| suite.version() == &rustls::version::TLS13));
        assert!(rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .is_err());
    }

    #[test]
    fn the_server_share_and_secret_have_the_rfc_10024_order() {
        let classical_peer = SECP384R1.start().unwrap();
        let mut client_share = classical_peer.pub_key().to_vec();
        client_share.extend_from_slice(&[0x42; 1568]);
        let reply = group::<TestKem>()
            .start_and_complete(&client_share)
            .unwrap();
        assert_eq!(u16::from(reply.group), 0x11ed);
        assert_eq!(reply.pub_key.len(), 1665);
        assert_eq!(reply.pub_key[0], 0x04);
        assert_eq!(&reply.pub_key[97..], &[0x64; 1568]);
        let expected = classical_peer.complete(&reply.pub_key[..97]).unwrap();
        assert_eq!(&reply.secret.secret_bytes()[..48], expected.secret_bytes());
        assert_eq!(&reply.secret.secret_bytes()[48..], &[0x31; 32]);
    }

    #[test]
    fn the_client_share_and_secret_have_the_rfc_10024_order() {
        let group = group::<TestKem>();
        let client = group.start().unwrap();
        let server = SECP384R1.start().unwrap();
        let mut server_share = server.pub_key().to_vec();
        server_share.extend_from_slice(&[0x64; 1568]);

        let client_share = client.pub_key();
        assert_eq!(client_share.len(), 1665);
        assert_eq!(client_share[0], 0x04);
        assert_eq!(&client_share[97..], &[0x42; 1568]);
        let expected = server.complete(&client_share[..97]).unwrap();
        let secret = client.complete(&server_share).unwrap();
        assert_eq!(&secret.secret_bytes()[..48], expected.secret_bytes());
        assert_eq!(&secret.secret_bytes()[48..], &[0x31; 32]);

        // The TLS adapter forwards the secret produced by implicit rejection.
        server_share[1664] ^= 1;
        let rejected = group.start().unwrap().complete(&server_share).unwrap();
        assert_eq!(&rejected.secret_bytes()[48..], &[0x77; 32]);
    }

    #[test]
    fn malformed_shares_are_peer_errors() {
        let group = group::<TestKem>();
        let mut share = group.start().unwrap().pub_key().to_vec();
        share[97] ^= 1;
        assert!(matches!(
            group.start_and_complete(&share),
            Err(INVALID_SHARE)
        ));

        share[0] = 0x02;
        assert!(matches!(
            group.start().unwrap().complete(&share),
            Err(INVALID_SHARE)
        ));
        assert!(matches!(group.start_and_complete(&[]), Err(INVALID_SHARE)));
        assert!(matches!(
            group.start().unwrap().complete(&[]),
            Err(INVALID_SHARE)
        ));
    }
}
