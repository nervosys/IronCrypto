//! NIST ACVP sample vector for ffdhe2048: test case 1 of test group 1 of
//! `KAS-FFC-SSC-Sp800-56Ar3` (dhEphem, ffdhe2048, AFT), from
//! <https://github.com/usnistgov/ACVP-Server/blob/b121fee031dc65d32c96f4109a42a10dacbe2076/gen-val/json-files/KAS-FFC-SSC-Sp800-56Ar3/internalProjection.json>
//! The same five cases are in `tests/data/ffdhe2048-acvp-kas-ffc-ssc-aft.json`.
//! NIST publishes no `KAS-FFC-SSC` sample vectors for the other nine groups.
//!
//! Then NIST ACVP sample vectors for MODP-2048 from `safePrimes-keyGen-1.0`
//! (test group 2) and `safePrimes-keyVer-1.0` (test group 2), at ACVP-Server
//! commit c719d09ba78c58c8a2083f0967c23fafb2e088bc, `internalProjection.json`
//! in each; all of both groups' cases are in
//! `tests/data/modp2048-acvp-safeprimes.json`. NIST publishes `safePrimes`
//! samples for MODP-2048 and ffdhe2048 only, and no shared secret for any MODP
//! group.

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

/// `safePrimes-keyGen-1.0` (MODP-2048), test case 4: `x`.
pub(super) const MODP2048_KEYGEN_4_X: &str = concat!(
    "40e17859413c69c714df9f2cebb5e6ed66adea374e226128e3cf763d7bd16867",
    "915c4a01b41569df9905f8830434adbb2bc0dd1f6303a568636f982ec905cf59",
    "8a884f9a245a06dc6b38d03c9a9b6a045acc1b2901599b10d32a5063d04bda0f",
    "bc741ed844ea2c17c7293d4c734cd2bbe71073ba109617fad08ee99af1b18db2",
    "f847b77eecf42618d7834cc93f28836dc44a6064fdcab704c2695166ab41af31",
    "c07b4420846c5b0261fd01adb3617232ca3f933d252604d5ec2a4ead4ef6c105",
    "6329051490bc3dcac7aa192282ed82440b5c9d13a44c0850b1cae8bf09861579",
    "2b80038849f17122f03188b568439dc84f74ee750079e6c5238d93851fdd99b8",
);

/// `safePrimes-keyGen-1.0` (MODP-2048), test case 4: `y`.
pub(super) const MODP2048_KEYGEN_4_Y: &str = concat!(
    "4f07cfd5ddbe5f53e9603389a5809f41e69f0d7c9d8d6cb299b9e13f1f31c3ea",
    "2851a33fdb015d294b9141710845c459ab241188d0487f37e9d9e101fe0cf54f",
    "eff25f8ef6627c60e510667289c29193a4d043e645b0bd1a8e9be3cb421785ee",
    "0c07203a077e1f9b64dacb92d4334fefef7a8d65209c4f6793ab7813d2ef4ac0",
    "9e1d486a34e764a8187b8c9018165912b6a5bb368520a8f38d869ddd3c9ea0e6",
    "bdb71f958a0cddc0c7ee50aaa86ac94cdc71e4cfae2f36878c92c1a334e2665e",
    "09e32a3713391c86331dc0cec4937cce4cb78446f867d2e3059589060f8b3f43",
    "52321f613bf53b23ea4ee5fff8bbeb26626bfca70113de0ed0859b19bd7c5817",
);

/// `safePrimes-keyGen-1.0` (MODP-2048), test case 5: `x`.
pub(super) const MODP2048_KEYGEN_5_X: &str = concat!(
    "3562df7c33fa4a5d79936c6c0754eb8a23e01a68766434a8e343b2f826324d90",
    "a2d4bbfabd492fd1c9095ef173ed6493bf6f7326c5c467fb28c1d49bdfc8e82e",
    "09937cca264ef8f419ae18eb8ddf6ff2cd3352c2949c12319beaa46fad9d17b9",
    "2f93ec77f59b33d6f2469af9d352db1b504f2b0a5494f0ed3f6f8a355fc1dee6",
    "60cb0c3c9aef1a3fd3c8e1ffe950b5e18dff36cc73738ea941f7d3a71cfe87c5",
    "81a3d42947c65e0f477672e49f5e9cb0461d23f035a3fe4f8ceb1b1ea46fd96e",
    "71175e742ef937f56122cf0062acd946f61747e03c2fa7d3087b0d97bf790514",
    "99e1334b9ac3ee832e7c0176e835307036a0b72c545923c7ed8f88805dfef430",
);

/// `safePrimes-keyGen-1.0` (MODP-2048), test case 5: `y`.
pub(super) const MODP2048_KEYGEN_5_Y: &str = concat!(
    "d47c27e4106fad5a143ea3abbf8ddd383fcc7562ca4b9339a10e48dbedf2f2c8",
    "a62b6b8290ddfcbd28bc12279296ec78958ef9274032661548add0ae7b9f50b8",
    "22ba984aa89bb77e69dfa4275cc493e1635b8003dc23142064f633819b8e32d3",
    "c34bc6459c1e7aa1ccebddc07aa5a945a5b9cb65892ec2d9c369c2e9e5321831",
    "509c1b974350b496cbfaaee13c234d2efcb022dbd5bae239450762fd9687f6dc",
    "016cdf463acb953a0959f90c6fd6a09549b0e854f43458306eb31ff49932a868",
    "af8c3bb778daa19d80a936ba8c9dc088a53b79f49fe85fc7379af87ca2ff036d",
    "d762dd3bc69208c8b1cf3ddd9dd25f675567eb8b7c42f34afcaf86be8b09c70b",
);

/// `safePrimes-keyVer-1.0` (MODP-2048), test case 16: `y`.
pub(super) const MODP2048_KEYVER_16_Y: &str = concat!(
    "87b174c76aab339286cbf3c18d698276faf3b8806ae898abde37ee50245a6d96",
    "a9e18dd153235fd70bf2131e3d58e50e01dc13f5e772c4e6d6053ab222a571ce",
    "a898f13addaea3b766da4e579cc0e059c4f82470cdbe680efb181ee41d608fd8",
    "ef25c3bdb24ffc78723cdc96855c82bb9e77d6b4e3336de636bca8a46fd85864",
    "da5f7a6bb96daa17058a9e64c45b980c26fcc5b04b7f08b41e72310a155ac83e",
    "1b2b8d56ddc591132ebb444b0ba8aed4c1c015d45f9257d2d1d14d5a4c0eacc0",
    "81d967fa20136921d64c8bfffcc99ea237fb9dd059bb3bdaed6db016435e421c",
    "4b4dd2f7e27d66b4cdceacc53139d48f77489a5fc2e12972070dd8d26d810257",
);
