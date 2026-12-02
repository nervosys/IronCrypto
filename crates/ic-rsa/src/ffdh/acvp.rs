//! NIST ACVP sample vector for ffdhe2048: test case 1 of test group 1 of
//! `KAS-FFC-SSC-Sp800-56Ar3` (dhEphem, ffdhe2048, AFT), from
//! <https://github.com/usnistgov/ACVP-Server/blob/b121fee031dc65d32c96f4109a42a10dacbe2076/gen-val/json-files/KAS-FFC-SSC-Sp800-56Ar3/internalProjection.json>
//! The same five cases are in `tests/data/ffdhe2048-acvp-kas-ffc-ssc-aft.json`.
//! NIST publishes no sample vectors for the other four groups.

/// The IUT's private key (`ephemeralPrivateIut`), 256 bytes.
pub(super) const ACVP_PRIVATE_IUT: &str = concat!(
    "71380e69933d9b7f45f1ca918946ee38caf12dbaeae8ab169b205f2ebd9f4381",
    "53791c5c768454bb280cd2cd9c73777947c951562e68529fd321c333c00055b0",
    "f5feffd1b0a0a2ccc513e9741332ce9a38e645019395164162467e41c080e599",
    "bd23f29df98ce5ba18858db705363a6a5a2f4ef77a205217546eaa29583531da",
    "dedcdd218729632c43a13540913fdfa108ca8f0cbbb0b958081b40ae20d64371",
    "93b87e210c8a2275a122e0eeb9e2b228ed16f069c5e590b7347312b285f8bbea",
    "7910e7b7eeef7202539467d769b4a832da593c254ecee9b440a3a82bf7f2ee44",
    "b6905cda7fdfd6e352a2d5acd3924618388040712d5bdbcbc5fe5a20048ef05c",
);

/// The IUT's public key (`ephemeralPublicIut`).
pub(super) const ACVP_PUBLIC_IUT: &str = concat!(
    "0a528b4bc71fff42113f2f21bd2bbd17eb2b5f15b0a15eda4dbb7864429e9655",
    "cda4b256d1655e5cd60062c92097008c6d2a461fc71da3339dcb9b77d0f30b4f",
    "b44ceb48991c0a0aaf5331593bf404469411ce24eacdd12a9ad46a9d3170f1cc",
    "28c006bc4d7b18b1948b61c560c04aa1a6f71a726078bde16d4ab75c164a64f3",
    "a8018f204873ebb2f05b4319ab139e9e94b8ea12b7381847fc7af95e01403998",
    "f3001f716cc0c67d50972e8dc21fccb44ae6bbc09f6776d0555b84765feb903e",
    "52501e3de577c2532acf755dc85cbb2a38036feaa4fda04f5e38af55a02b4669",
    "273e5406fdfd6d7fc13195fcfcfde023dd9acc85f23b0cbe7d4b4cf489cbfd51",
);

/// The peer's public key (`ephemeralPublicServer`).
pub(super) const ACVP_PUBLIC_SERVER: &str = concat!(
    "d15b2174dc6b2d45f0d5ef1de4d909749501870632f1d41b6a483a57033c3787",
    "2bd58c47d8405883ea956737eaefffa366962a6082c72148a7ca521d9ebcb8f2",
    "e61b3ca1720e0b084c2931f061ebf61766471dc82018b1b1873f5ef9f14ba866",
    "5ac91eb1fcdf11a44425b3b4177f8ae4717a98e5b9d3f9570857a1d230c40eef",
    "15bd3e96f46830eeb995e6b814da23205dd6a1408ad4892610d260813a2b4b9e",
    "a38ce8f8250c5db37b2026375eda1a8cba439f63d96008f625b56d08275e6e77",
    "3e9dee435b9d0a2e831d02cd03aa5d9ebaa7fc752c75b3179fa43d4ee89945dc",
    "2c44017c7c9abcd4a21003b982c4bd398d2c228e4689704518056625517b50ad",
);

/// The shared secret (`z`).
pub(super) const ACVP_Z: &str = concat!(
    "5d52a8867a2b18fc492429e6b78a366e4a9acfc76cd500b92e993f1ebe29445f",
    "394f34e4893a1e39018624a5af0b27b665c5a8f1957e3043d33f13ddda808e80",
    "24e20dfdccfce80c9de65d5ca18c762828e3a9044e97bfa051007972ab2003c5",
    "ec00b7e6d29dea98e11e0e85405477cbbf9219c018bda9197657f139e75ba16a",
    "6c68bbfa654bc3d45b52ea06e7d65bcb6dcb35e6a05941938d0d195f4fd1c12b",
    "dc184c104bf97879a25b69847b973aad933588eba91e414a0ee5169259691cb3",
    "fe551fe8a748d3f93ed323d01888bca0c87aebd0e3bbb48f6836e46d5558f288",
    "9eaab86804c68c1509243c63a24ddeff0566ff726ad3385add44c811cb09b46f",
);
