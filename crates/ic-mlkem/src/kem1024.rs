//! ML-KEM-1024 (FIPS 203), checked against NIST's ACVP vectors.
//!
//! The same scheme as [`crate::kem`], ML-KEM-768, instantiated with FIPS 203's
//! ML-KEM-1024 parameters: module rank 4, noise widths 2 and 2, and
//! ciphertext compression widths 11 and 5. The private `scheme` module says why it
//! is one body with three instantiations.
//!
//! Checked against every ML-KEM-1024 key-generation and encapsulation case in
//! NIST's ACVP vectors, 25 of each, drawn from the same pinned ACVP-Server
//! commit as ML-KEM-768's.

crate::scheme::ml_kem!(MlKem1024, "ML-KEM-1024.", 4, 2, 2, 11, 5);

impl ic_core::traits::Algorithm for MlKem1024 {
    const ID: &'static str = "ml-kem-1024";
    const NAME: &'static str = "ML-KEM-1024";
}

impl ic_core::traits::MlKem1024 for MlKem1024 {
    fn keygen(
        rng: &mut dyn ic_core::traits::RandomSource,
        ek: &mut [u8; ENCAPS_KEY_LEN],
        dk: &mut [u8; DECAPS_KEY_LEN],
    ) -> ic_core::Result<()> {
        Self::keygen(rng, ek, dk)
    }

    fn encapsulate(
        rng: &mut dyn ic_core::traits::RandomSource,
        ek: &[u8; ENCAPS_KEY_LEN],
        ct: &mut [u8; CIPHERTEXT_LEN],
        shared: &mut [u8; SHARED_SECRET_LEN],
    ) -> ic_core::Result<()> {
        Self::encapsulate(rng, ek, ct, shared)
    }

    fn decapsulate(
        dk: &[u8; DECAPS_KEY_LEN],
        ct: &[u8; CIPHERTEXT_LEN],
        shared: &mut [u8; SHARED_SECRET_LEN],
    ) -> ic_core::Result<()> {
        Self::decapsulate(dk, ct, shared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sizes FIPS 203 tabulates for ML-KEM-1024. They follow from the
    /// parameters rather than from this code, so a wrong parameter shows here.
    #[test]
    fn the_sizes_match_the_standard() {
        assert_eq!(ENCAPS_KEY_LEN, 1568);
        assert_eq!(DECAPS_KEY_LEN, 3168);
        assert_eq!(CIPHERTEXT_LEN, 1568);
        assert_eq!(SHARED_SECRET_LEN, 32);
        // Signal's ML-KEM Braid specification, revision 1, section 2.2's table
        // of the incremental interface's sizes for ML-KEM-1024.
        assert_eq!(EK_VECTOR_LEN, 1536);
        assert_eq!(CT1_LEN, 1408);
        assert_eq!(CT2_LEN, 160);
        assert_eq!(CT1_LEN + CT2_LEN, CIPHERTEXT_LEN);
    }

    /// The two halves of the incremental interface are FIPS 203 `Encaps`
    /// split, not something like it: for random keys and messages they give
    /// exactly `encapsulate_deterministic`'s ciphertext and secret (which the
    /// ACVP vectors pin), and decapsulation agrees.
    #[test]
    fn incremental_encapsulation_is_encapsulation() {
        let mut rng = ic_drbg::Rng::from_entropy(&[3u8; 32], b"ml-kem-1024 incremental").unwrap();
        for _ in 0..8 {
            let mut ek = [0u8; ENCAPS_KEY_LEN];
            let mut dk = [0u8; DECAPS_KEY_LEN];
            MlKem1024::keygen(&mut rng, &mut ek, &mut dk).unwrap();
            let m: [u8; 32] = rng.random_array().unwrap();

            let mut ct = [0u8; CIPHERTEXT_LEN];
            let mut whole = [0u8; 32];
            MlKem1024::encapsulate_deterministic(&m, &ek, &mut ct, &mut whole).unwrap();

            let mut rho = [0u8; 32];
            rho.copy_from_slice(&ek[EK_VECTOR_LEN..]);
            let hash = crate::scheme::h(&ek);
            let mut ct1 = [0u8; CT1_LEN];
            let mut ct2 = [0u8; CT2_LEN];
            let mut secret = [0u8; ENCAPS_SECRET_LEN];
            let mut early = [0u8; 32];
            MlKem1024::encapsulate1_deterministic(
                &m,
                &rho,
                &hash,
                &mut ct1,
                &mut secret,
                &mut early,
            )
            .unwrap();
            MlKem1024::encapsulate2(&secret, &ek, &mut ct2).unwrap();
            assert_eq!(early, whole);
            assert_eq!(&ct[..CT1_LEN], &ct1[..]);
            assert_eq!(&ct[CT1_LEN..], &ct2[..]);

            let mut got = [0u8; 32];
            MlKem1024::decapsulate(&dk, &ct, &mut got).unwrap();
            assert_eq!(got, early);
        }
    }

    /// The second half refuses a key other than the one the first half was
    /// given, and a key failing the modulus check.
    #[test]
    fn the_second_half_checks_the_key() {
        let mut rng = ic_drbg::Rng::from_entropy(&[4u8; 32], b"ml-kem-1024 incremental").unwrap();
        let mut ek = [0u8; ENCAPS_KEY_LEN];
        let mut dk = [0u8; DECAPS_KEY_LEN];
        MlKem1024::keygen(&mut rng, &mut ek, &mut dk).unwrap();
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&ek[EK_VECTOR_LEN..]);
        let hash = crate::scheme::h(&ek);
        let mut ct1 = [0u8; CT1_LEN];
        let mut ct2 = [0u8; CT2_LEN];
        let mut secret = [0u8; ENCAPS_SECRET_LEN];
        let mut ss = [0u8; 32];
        MlKem1024::encapsulate1(&mut rng, &rho, &hash, &mut ct1, &mut secret, &mut ss).unwrap();

        let mut other = ek;
        other[100] ^= 1;
        assert_eq!(
            MlKem1024::encapsulate2(&secret, &other, &mut ct2)
                .unwrap_err()
                .kind(),
            ic_core::ErrorKind::InvalidParameter
        );
        let mut reseeded = ek;
        reseeded[EK_VECTOR_LEN] ^= 1;
        assert!(MlKem1024::encapsulate2(&secret, &reseeded, &mut ct2).is_err());
        // Coefficient 0 of t set to 0xFFF, at or above q: the modulus check.
        let mut non_canonical = ek;
        non_canonical[0] = 0xff;
        non_canonical[1] |= 0x0f;
        assert_eq!(
            MlKem1024::encapsulate2(&secret, &non_canonical, &mut ct2)
                .unwrap_err()
                .kind(),
            ic_core::ErrorKind::MalformedEncoding
        );
        assert_eq!(ct2, [0u8; CT2_LEN], "nothing is written on refusal");
        MlKem1024::encapsulate2(&secret, &ek, &mut ct2).unwrap();
    }

    /// Generate, encapsulate, decapsulate, and agree; then tamper and disagree.
    #[test]
    fn encapsulation_and_decapsulation_agree() {
        let mut rng = ic_drbg::Rng::from_entropy(&[0u8; 32], b"ml-kem-1024").unwrap();
        let mut ek = [0u8; ENCAPS_KEY_LEN];
        let mut dk = [0u8; DECAPS_KEY_LEN];
        MlKem1024::keygen(&mut rng, &mut ek, &mut dk).unwrap();
        let mut ct = [0u8; CIPHERTEXT_LEN];
        let (mut sent, mut received) = ([0u8; 32], [0u8; 32]);
        MlKem1024::encapsulate(&mut rng, &ek, &mut ct, &mut sent).unwrap();
        MlKem1024::decapsulate(&dk, &ct, &mut received).unwrap();
        assert_eq!(sent, received);
        ct[7] ^= 1;
        MlKem1024::decapsulate(&dk, &ct, &mut received).unwrap();
        assert_ne!(
            sent, received,
            "a tampered ciphertext must not yield the secret"
        );
    }
}
