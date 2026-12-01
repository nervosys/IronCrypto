//! The Brainpool `r1` curves: brainpoolP256r1, brainpoolP384r1 and
//! brainpoolP512r1.
//!
//! Domain parameters are RFC 5639 sections 3.4, 3.6 and 3.7; the twisted `t1`
//! curves are not offered. TLS use is RFC 7027. Each curve has a pseudo-random
//! `a` (not `-3`), `p = 3 mod 4`, `p` of no special form and cofactor 1.
//!
//! The field, group law, ECDSA and ECDH are the generic code in `crate::nist`:
//! a Montgomery ring over `p`, the Jacobian group law with the general
//! doubling `alpha = 3 X^2 + a Z^4`
//! (`crate::nist::point::ACoefficient::General`), constant-time scalar
//! multiplication on signed windows, RFC 6979 nonces and a Fermat inversion in
//! the scalar ring. Nothing is specialised to the primes, so these are slower
//! than P-256 and P-384, which have assembly for theirs.
//!
//! Each curve is paired with the SHA-2 hash of its own size (SHA-256, SHA-384,
//! SHA-512), which is what the Wycheproof sets use.
//!
//! Published vectors: RFC 7027 Appendix A (ECDH, all three curves) is the ECDH
//! self-test and is also run in full in `tests/weierstrass_wycheproof.rs`, with
//! the C2SP Wycheproof ECDH and ECDSA sets; the ECDSA self-test verifies
//! Wycheproof test 1 of each P1363 set. RFC 6979 publishes no Brainpool
//! vectors.
//!
//! FIPS status: see the ontology entries and `docs/FIPS.md`.

use crate::weierstrass::weierstrass_curve;

/// brainpoolP256r1 (RFC 5639 section 3.4), with SHA-256.
pub mod p256r1 {
    use super::weierstrass_curve;

    weierstrass_curve! {
        curve: BrainpoolP256r1,
        name: "brainpoolP256r1",
        limbs: 4,
        bytes: 32,
        order_bits: 256,
        window_entries: 8,
        a_form: General,
        p: [
            0x2013_481d_1f6e_5377,
            0x6e3b_f623_d526_2028,
            0x3e66_0a90_9d83_8d72,
            0xa9fb_57db_a1ee_a9bc,
        ],
        n: [
            0x901e_0e82_9748_56a7,
            0x8c39_7aa3_b561_a6f7,
            0x3e66_0a90_9d83_8d71,
            0xa9fb_57db_a1ee_a9bc,
        ],
        a: [
            0xe94a_4b44_f330_b5d9,
            0xfb80_55c1_26dc_5c6c,
            0xeef6_7530_417a_ffe7,
            0x7d5a_0975_fc2c_3057,
        ],
        b: [
            0x6bcc_dc18_ff8c_07b6,
            0x9584_1629_5cf7_e1ce,
            0xf330_b5d9_bbd7_7cbf,
            0x26dc_5c6c_e94a_4b44,
        ],
        gx: [
            0x3a44_53bd_9ace_3262,
            0xb9de_27e1_e3bd_23c2,
            0x2c4b_482f_fc81_b7af,
            0x8bd2_aeb9_cb7e_57cb,
        ],
        gy: [
            0x5c1d_54c7_2f04_6997,
            0xc277_4513_2ded_8e54,
            0x97f8_461a_1461_1dc9,
            0x547e_f835_c3da_c4fd,
        ],
        digest: ic_hash::Sha256,
        hmac: ic_mac::HmacSha256,
        field_doc: "The coordinate field, GF(p).",
        scalar_doc: "The scalar ring, Z/nZ where n is the order of the base point.",
        curve_doc: "The brainpoolP256r1 curve.",
        ecdsa: EcdsaBrainpoolP256r1Sha256,
        ecdsa_id: "ecdsa-brainpoolp256r1-sha256",
        ecdsa_name: "ECDSA brainpoolP256r1 with SHA-256",
        ecdsa_doc: "ECDSA over brainpoolP256r1 (RFC 5639) with SHA-256.",
        ecdh: EcdhBrainpoolP256r1,
        ecdh_id: "ecdh-brainpoolp256r1",
        ecdh_name: "ECDH brainpoolP256r1",
        ecdh_doc: "ECDH over brainpoolP256r1 (RFC 5639; the TLS use is RFC 7027).",
        ecdsa_kat: {
            msg: b"123400",
            public_key: b"04019a2d9637743a63ddaefdbca0ee229a163b809b9b145e5313bbeb8defeab9d6548caf89bf5ba49499404145651234336401b9b2843a579ed152e090f11b9e59",
            signature: b"0a5f8c70ba2d0842d5d0f841f160ad15195769a8159bfe692634d73d469d111f426e857aad3ff7aa96e4d200c03b45f1846a36d089ee3917768ca1a0d6d4da6e",
        },
        ecdh_kat: {
            private_key: b"81db1ee100150ff2ea338d708271be38300cb54241d79950f77b063039804f1d",
            peer: b"048d2d688c6cf93e1160ad04cc4429117dc2c41825e1e9fca0addd34e6f1b39f7b990c57520812be512641e47034832106bc7d3e8dd0e4c7f1136d7006547cec6a",
            shared: b"89afc39d41d3b327814b80940b042590f96556ec91e6ae7939bce31f3a18bf2b",
        },
    }
}

/// brainpoolP384r1 (RFC 5639 section 3.6), with SHA-384.
pub mod p384r1 {
    use super::weierstrass_curve;

    weierstrass_curve! {
        curve: BrainpoolP384r1,
        name: "brainpoolP384r1",
        limbs: 6,
        bytes: 48,
        order_bits: 384,
        window_entries: 8,
        a_form: General,
        p: [
            0x8747_0013_3107_ec53,
            0xacd3_a729_901d_1a71,
            0x12b1_da19_7fb7_1123,
            0x152f_7109_ed54_56b4,
            0x0f5d_6f7e_50e6_41df,
            0x8cb9_1e82_a338_6d28,
        ],
        n: [
            0x3b88_3202_e904_6565,
            0xcf3a_b6af_6b7f_c310,
            0x1f16_6e6c_ac04_25a7,
            0x152f_7109_ed54_56b3,
            0x0f5d_6f7e_50e6_41df,
            0x8cb9_1e82_a338_6d28,
        ],
        a: [
            0x04a8_c7dd_22ce_2826,
            0x8aa5_814a_503a_d4eb,
            0x1391_65ef_ba91_f90f,
            0xc2be_a28e_4fb2_2787,
            0x3c72_080a_ce05_afa0,
            0x7bc3_82c6_3d8c_150c,
        ],
        b: [
            0x3ab7_8696_fa50_4c11,
            0x7cb4_3902_95db_c994,
            0x2e88_0ea5_3eeb_62d5,
            0x2fb7_7de1_07dc_d2a6,
            0x8b39_b554_16f0_447c,
            0x04a8_c7dd_22ce_2826,
        ],
        gx: [
            0xef87_b2e2_47d4_af1e,
            0xe826_e034_36d6_46aa,
            0xdb7f_cafe_0cbd_10e8,
            0x8847_a3e7_7ef1_4fe3,
            0xa2a6_3a81_b7c1_3f6b,
            0x1d1c_64f0_68cf_45ff,
        ],
        gy: [
            0x4282_0341_263c_5315,
            0x0e46_4621_7791_8111,
            0xe19c_054f_f991_2928,
            0x62b7_0b29_feec_5864,
            0x5cb1_eb8e_95cf_d552,
            0x8abe_1d75_20f9_c2a4,
        ],
        digest: ic_hash::Sha384,
        hmac: ic_mac::HmacSha384,
        field_doc: "The coordinate field, GF(p).",
        scalar_doc: "The scalar ring, Z/nZ where n is the order of the base point.",
        curve_doc: "The brainpoolP384r1 curve.",
        ecdsa: EcdsaBrainpoolP384r1Sha384,
        ecdsa_id: "ecdsa-brainpoolp384r1-sha384",
        ecdsa_name: "ECDSA brainpoolP384r1 with SHA-384",
        ecdsa_doc: "ECDSA over brainpoolP384r1 (RFC 5639) with SHA-384.",
        ecdh: EcdhBrainpoolP384r1,
        ecdh_id: "ecdh-brainpoolp384r1",
        ecdh_name: "ECDH brainpoolP384r1",
        ecdh_doc: "ECDH over brainpoolP384r1 (RFC 5639; the TLS use is RFC 7027).",
        ecdsa_kat: {
            msg: b"123400",
            public_key: b"04192ed5ce547d2336911d3f6cecba227f08df077f6242a9147a914e854e6e32d325fd23ccc42921dc4a7e4c2eb71defd3631e69079ba982e7a1cad0a39eff47fc6d6e3a280d081286b624886ba1f3069671ec1a29986d84fb79736d2799e6fc21",
            signature: b"0e8e114a1c351405560bf8d47b166bfe957087a8003b353433b6144f7ee7d6f79c8dd14ef229fa7a2f2782bf33708b9183aa7ba485dc060df9922f9ccc5da29adb75d44671d18bad0636d2e09c5e2f95e892a79b9fd3b37e1f798b157b567a24",
        },
        ecdh_kat: {
            private_key: b"1e20f5e048a5886f1f157c74e91bde2b98c8b52d58e5003d57053fc4b0bd65d6f15eb5d1ee1610df870795143627d042",
            peer: b"044d44326f269a597a5b58bba565da5556ed7fd9a8a9eb76c25f46db69d19dc8ce6ad18e404b15738b2086df37e71d1eb462d692136de56cbe93bf5fa3188ef58bc8a3a0ec6c1e151a21038a42e9185329b5b275903d192f8d4e1f32fe9cc78c48",
            shared: b"0bd9d3a7ea0b3d519d09d8e48d0785fb744a6b355e6304bc51c229fbbce239bbadf6403715c35d4fb2a5444f575d4f42",
        },
    }
}

/// brainpoolP512r1 (RFC 5639 section 3.7), with SHA-512.
pub mod p512r1 {
    use super::weierstrass_curve;

    weierstrass_curve! {
        curve: BrainpoolP512r1,
        name: "brainpoolP512r1",
        limbs: 8,
        bytes: 64,
        order_bits: 512,
        window_entries: 8,
        a_form: General,
        p: [
            0x28aa_6056_583a_48f3,
            0x2881_ff2f_2d82_c685,
            0xaecd_a12a_e6a3_80e6,
            0x7d4d_9b00_9bc6_6842,
            0xd663_9cca_7033_0871,
            0xcb30_8db3_b3c9_d20e,
            0x3fd4_e6ae_33c9_fc07,
            0xaadd_9db8_dbe9_c48b,
        ],
        n: [
            0xb587_9682_9ca9_0069,
            0x1db1_d381_085d_dadd,
            0x4186_6119_7fac_1047,
            0x553e_5c41_4ca9_2619,
            0xd663_9cca_7033_0870,
            0xcb30_8db3_b3c9_d20e,
            0x3fd4_e6ae_33c9_fc07,
            0xaadd_9db8_dbe9_c48b,
        ],
        a: [
            0xe7c1_ac4d_77fc_94ca,
            0x7f11_17a7_2bf2_c7b9,
            0x0a2e_f1c9_8b9a_c8b5,
            0x2ded_5d5a_a825_3aa1,
            0xa834_41ca_ea98_63bc,
            0x94cb_dd8d_3df9_1610,
            0xe232_7145_ac23_4cc5,
            0x7830_a331_8b60_3b89,
        ],
        b: [
            0x2809_bd63_8016_f723,
            0x9840_50b7_5eba_e5dd,
            0x77fc_94ca_dc08_3e67,
            0x2bf2_c7b9_e7c1_ac4d,
            0x8b9a_c8b5_7f11_17a7,
            0xa825_3aa1_0a2e_f1c9,
            0xea98_63bc_2ded_5d5a,
            0x3df9_1610_a834_41ca,
        ],
        gx: [
            0x8b35_2209_bcb9_f822,
            0x7c6d_5047_406a_5e68,
            0x50d1_687b_93b9_7d5f,
            0xff3b_1f78_e2d0_d48d,
            0xb43b_62ee_f4d0_098e,
            0x85ed_9f70_b5d9_16c1,
            0x5a21_322e_9c4c_6a93,
            0x81ae_e4bd_d82e_d964,
        ],
        gy: [
            0x78cd_1e0f_3ad8_0892,
            0xd1ca_2b2f_a8f0_5406,
            0x5bca_4bd8_8a27_63ae,
            0xb2dc_de49_4a5f_485e,
            0xa000_c55b_881f_8111,
            0xf209_f700_24a5_7b1a,
            0xc0ea_bfa9_cf78_22fd,
            0x7dde_385d_5663_32ec,
        ],
        digest: ic_hash::Sha512,
        hmac: ic_mac::HmacSha512,
        field_doc: "The coordinate field, GF(p).",
        scalar_doc: "The scalar ring, Z/nZ where n is the order of the base point.",
        curve_doc: "The brainpoolP512r1 curve.",
        ecdsa: EcdsaBrainpoolP512r1Sha512,
        ecdsa_id: "ecdsa-brainpoolp512r1-sha512",
        ecdsa_name: "ECDSA brainpoolP512r1 with SHA-512",
        ecdsa_doc: "ECDSA over brainpoolP512r1 (RFC 5639) with SHA-512.",
        ecdh: EcdhBrainpoolP512r1,
        ecdh_id: "ecdh-brainpoolp512r1",
        ecdh_name: "ECDH brainpoolP512r1",
        ecdh_doc: "ECDH over brainpoolP512r1 (RFC 5639; the TLS use is RFC 7027).",
        ecdsa_kat: {
            msg: b"123400",
            public_key: b"0467cea1bedf84cbdcba69a05bb2ce3a2d1c9d911d236c480929a16ad697b45a6ca127079fe8d7868671e28ef33bdf9319e2e51c84b190ac5c91b51baf0a980ba500a7e79006194b5378f65cbe625ef2c47c64e56040d873b995b5b1ebaa4a6ce971da164391ff619af3bcfc71c5e1ad27ee0e859c2943e2de8ef7c43d3c976e9b",
            signature: b"0bd2593447cc6c02caf99d60418dd42e9a194c910e6755ed0c7059acac656b04ccfe1e8348462ee43066823aee2fed7ca012e9890dfb69866d7ae88b6506f9c744b42304e693796618d090dbcb2a2551c3cb78534611e61fd9d1a5c0938b5b8ec6ed53d2d28999eabbd8e7792d167fcf582492403a6a0f7cc94c73a28fb76b71",
        },
        ecdh_kat: {
            private_key: b"16302ff0dbbb5a8d733dab7141c1b45acbc8715939677f6a56850a38bd87bd59b09e80279609ff333eb9d4c061231fb26f92eeb04982a5f1d1764cad57665422",
            peer: b"049d45f66de5d67e2e6db6e93a59ce0bb48106097ff78a081de781cdb31fce8ccbaaea8dd4320c4119f1e9cd437a2eab3731fa9668ab268d871deda55a5473199f2fdc313095bcdd5fb3a91636f07a959c8e86b5636a1e930e8396049cb481961d365cc11453a06c719835475b12cb52fc3c383bce35e27ef194512b71876285fa",
            shared: b"a7927098655f1f9976fa50a9d566865dc530331846381c87256baf3226244b76d36403c024d7bbf0aa0803eaff405d3d24f11a9b5c0bef679fe1454b21c4cd1f",
        },
    }
}
