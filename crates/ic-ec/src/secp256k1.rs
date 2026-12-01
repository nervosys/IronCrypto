//! secp256k1.
//!
//! The Koblitz curve `y^2 = x^3 + 7` over `p = 2^256 - 2^32 - 977`, which
//! Bitcoin, Ethereum and much of the blockchain world signs with. Parameters
//! are SEC 2 v2.0 section 2.4.1 (<https://www.secg.org/sec2-v2.pdf>).
//!
//! **Not FIPS approved.** SP 800-186 does not list it, so the ontology marks it
//! `not-approved` and the `ic_approved_only` build leaves this module out.
//!
//! The field, group law, ECDSA and ECDH are the generic code in `crate::nist`
//! that P-256, P-384 and P-521 run: a Montgomery ring over `p` (no use is made
//! of its special form), constant-time scalar multiplication on signed
//! five-bit windows, RFC 6979 nonces and a Fermat inversion in the scalar
//! ring. `a = 0` selects the doubling `alpha = 3 X^2`
//! (`crate::nist::point::ACoefficient::Zero`); the Jacobian addition does not
//! involve `a`, so the complete group law is the NIST one with that doubling.
//! The GLV endomorphism is not used.
//!
//! Paired with SHA-256. Signatures are not normalised to low `s`: Bitcoin's
//! rule is policy, not part of ECDSA; use [`EcdsaSecp256k1Sha256::normalize_s`]
//! where a protocol asks for it.
//!
//! Published vectors: the C2SP Wycheproof sets `ecdh_secp256k1_test.json` and
//! `ecdsa_secp256k1_sha256_test.json` (and the `p1363` form), in
//! `tests/weierstrass_wycheproof.rs`. RFC 6979 publishes none for this curve.
//! The ECDSA self-test verifies Wycheproof test 1 of the P1363 set, the ECDH
//! one Wycheproof test 1 of the ECDH set.

use crate::weierstrass::weierstrass_curve;

weierstrass_curve! {
    curve: Secp256k1,
    name: "secp256k1",
    limbs: 4,
    bytes: 32,
    order_bits: 256,
    window_entries: 8,
    a_form: Zero,
    p: [
        0xffff_fffe_ffff_fc2f,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    n: [
        0xbfd2_5e8c_d036_4141,
        0xbaae_dce6_af48_a03b,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
    ],
    a: [
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
    ],
    b: [
        0x0000_0000_0000_0007,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
    ],
    gx: [
        0x59f2_815b_16f8_1798,
        0x029b_fcdb_2dce_28d9,
        0x55a0_6295_ce87_0b07,
        0x79be_667e_f9dc_bbac,
    ],
    gy: [
        0x9c47_d08f_fb10_d4b8,
        0xfd17_b448_a685_5419,
        0x5da4_fbfc_0e11_08a8,
        0x483a_da77_26a3_c465,
    ],
    digest: ic_hash::Sha256,
    hmac: ic_mac::HmacSha256,
    field_doc: "The coordinate field, GF(p).",
    scalar_doc: "The scalar ring, Z/nZ where n is the order of the base point.",
    curve_doc: "The secp256k1 curve.",
    ecdsa: EcdsaSecp256k1Sha256,
    ecdsa_id: "ecdsa-secp256k1-sha256",
    ecdsa_name: "ECDSA secp256k1 with SHA-256",
    ecdsa_doc: "ECDSA over secp256k1 with SHA-256.",
    ecdh: EcdhSecp256k1,
    ecdh_id: "ecdh-secp256k1",
    ecdh_name: "ECDH secp256k1",
    ecdh_doc: "ECDH over secp256k1.",
    ecdsa_kat: {
        msg: b"123400",
        public_key: b"04b838ff44e5bc177bf21189d0766082fc9d843226887fc9760371100b7ee20a6ff0c9d75bfba7b31a6bca1974496eeb56de357071955d83c4b1badaa0b21832e9",
        signature: b"813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc9832365900e75ad233fcc908509dbff5922647db37c21f4afd3203ae8dc4ae7794b0f87",
    },
    ecdh_kat: {
        private_key: b"f4b7ff7cccc98813a69fae3df222bfe3f4e28f764bf91b4a10d8096ce446b254",
        peer: b"04d8096af8a11e0b80037e1ee68246b5dcbb0aeb1cf1244fd767db80f3fa27da2b396812ea1686e7472e9692eaf3e958e50e9500d3b4c77243db1f2acd67ba9cc4",
        shared: b"544dfae22af6af939042b1d85b71a1e49e9a5614123c4d6ad0c8af65baf87d65",
    },
}
