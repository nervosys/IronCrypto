//! The parameter sets, section 9.1 of draft-longa-cfrg-frodokem-04: Table 1
//! for what FrodoKEM and eFrodoKEM share at each size, Tables 2 and 3 for
//! `lenSE` and `lensalt`, which are all that separate them, and Table 5 for
//! the error distributions' tables.
//!
//! `n` is the const parameter `N` of [`Params`] rather than one of its
//! constants, so that the matrices can be arrays of `N` entries.

/// `nHat`, written `nbar` here as in the designers' code: 8 in every set.
pub(crate) const NBAR: usize = 8;
/// `lenA / 8`: bytes of `seedA` and of `z`, 16 in every set.
pub(crate) const LEN_A: usize = 16;
/// The largest `lensec / 8` and `lenSE / 8` of any set, for buffers.
pub(crate) const MAX_SEC: usize = 32;
/// See [`MAX_SEC`].
pub(crate) const MAX_SE: usize = 64;

/// One parameter set, `n` being `N`.
pub(crate) trait Params<const N: usize> {
    /// `D`: q = 2^D.
    const D: u32;
    /// `B`, the bits each entry of the encoded message carries.
    const B: u32;
    /// `lensec / 8`: bytes of `s`, `u`, `k`, `pkh` and the shared secret.
    const LEN_SEC: usize;
    /// `lenSE / 8`: bytes of `seedSE`.
    const LEN_SE: usize;
    /// `lensalt / 8`: bytes of the salt, 0 for eFrodoKEM.
    const LEN_SALT: usize;
    /// `T_chi(0) .. T_chi(d)`, Table 5. `T_chi(d)` is never read by `Sample`.
    const T_CHI: &'static [u16];
    /// Whether the set hashes with SHAKE256; SHAKE128 otherwise (Table 1).
    const SHAKE256: bool;

    /// Bytes of a packed `n x nbar` or `nbar x n` matrix.
    const PACKED_N_NBAR: usize = Self::D as usize * N * NBAR / 8;
    /// Bytes of a packed `nbar x nbar` matrix.
    const PACKED_NBAR_NBAR: usize = Self::D as usize * NBAR * NBAR / 8;
    /// `seedA || b`.
    const PUBLIC_KEY_LEN: usize = LEN_A + Self::PACKED_N_NBAR;
    /// `s || seedA || b || S^T || pkh`.
    const SECRET_KEY_LEN: usize = 2 * Self::LEN_SEC + Self::PUBLIC_KEY_LEN + 2 * N * NBAR;
    /// `c1 || c2 || salt`.
    const CIPHERTEXT_LEN: usize = Self::PACKED_N_NBAR + Self::PACKED_NBAR_NBAR + Self::LEN_SALT;
    /// `s || seedSE || z`, drawn in that order (section 7.1, and one call in
    /// the designers' `crypto_kem_keypair`).
    const KEYGEN_RANDOMNESS_LEN: usize = Self::LEN_SEC + Self::LEN_SE + LEN_A;
    /// `u || salt` (section 7.2, one call in `crypto_kem_enc`); `u` alone for
    /// eFrodoKEM.
    const ENCAPS_RANDOMNESS_LEN: usize = Self::LEN_SEC + Self::LEN_SALT;
}

/// Table 5, FrodoKEM-640.
const T_CHI_640: &[u16] = &[
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767,
];
/// Table 5, FrodoKEM-976.
const T_CHI_976: &[u16] = &[
    5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767,
];
/// Table 5, FrodoKEM-1344.
pub(crate) const T_CHI_1344: &[u16] = &[9142, 23462, 30338, 32361, 32725, 32765, 32767];

macro_rules! set {
    ($name:ident, $n:literal, $id:literal, d = $d:literal, b = $b:literal,
     sec = $sec:literal, se = $se:literal, salt = $salt:literal, $t:ident, shake256 = $s:literal) => {
        #[doc = concat!("The parameters of ", $id, ".")]
        pub(crate) struct $name;
        impl Params<$n> for $name {
            const D: u32 = $d;
            const B: u32 = $b;
            const LEN_SEC: usize = $sec;
            const LEN_SE: usize = $se;
            const LEN_SALT: usize = $salt;
            const T_CHI: &'static [u16] = $t;
            const SHAKE256: bool = $s;
        }
    };
}

// Table 1, with Table 2 (FrodoKEM: lenSE and lensalt twice lensec) and
// Table 3 (eFrodoKEM: lenSE = lensec, no salt).
set!(
    Frodo640,
    640,
    "frodokem-640",
    d = 15,
    b = 2,
    sec = 16,
    se = 32,
    salt = 32,
    T_CHI_640,
    shake256 = false
);
set!(
    Frodo976,
    976,
    "frodokem-976",
    d = 16,
    b = 3,
    sec = 24,
    se = 48,
    salt = 48,
    T_CHI_976,
    shake256 = true
);
set!(
    Frodo1344,
    1344,
    "frodokem-1344",
    d = 16,
    b = 4,
    sec = 32,
    se = 64,
    salt = 64,
    T_CHI_1344,
    shake256 = true
);
set!(
    EFrodo640,
    640,
    "efrodokem-640",
    d = 15,
    b = 2,
    sec = 16,
    se = 16,
    salt = 0,
    T_CHI_640,
    shake256 = false
);
set!(
    EFrodo976,
    976,
    "efrodokem-976",
    d = 16,
    b = 3,
    sec = 24,
    se = 24,
    salt = 0,
    T_CHI_976,
    shake256 = true
);
set!(
    EFrodo1344,
    1344,
    "efrodokem-1344",
    d = 16,
    b = 4,
    sec = 32,
    se = 32,
    salt = 0,
    T_CHI_1344,
    shake256 = true
);

/// Table 6's sizes, checked against what the parameters give: secret key,
/// public key, ciphertext, shared secret.
const fn sizes<P: Params<N>, const N: usize>() -> [usize; 4] {
    [
        P::SECRET_KEY_LEN,
        P::PUBLIC_KEY_LEN,
        P::CIPHERTEXT_LEN,
        P::LEN_SEC,
    ]
}
const fn eq(a: [usize; 4], b: [usize; 4]) -> bool {
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
}
const _: () = assert!(eq(sizes::<Frodo640, 640>(), [19_888, 9_616, 9_752, 16]));
const _: () = assert!(eq(sizes::<EFrodo640, 640>(), [19_888, 9_616, 9_720, 16]));
const _: () = assert!(eq(sizes::<Frodo976, 976>(), [31_296, 15_632, 15_792, 24]));
const _: () = assert!(eq(sizes::<EFrodo976, 976>(), [31_296, 15_632, 15_744, 24]));
const _: () = assert!(eq(sizes::<Frodo1344, 1344>(), [43_088, 21_520, 21_696, 32]));
const _: () = assert!(eq(
    sizes::<EFrodo1344, 1344>(),
    [43_088, 21_520, 21_632, 32]
));

/// What the code assumes of every set: `B * nbar^2 / 8 = lensec / 8` (the
/// message fills `u`), 2^B <= q, the buffers are large enough, the table
/// has `d + 1` entries below 2^15, and a packed group of eight entries is
/// `D` whole bytes.
const fn sound<P: Params<N>, const N: usize>() -> bool {
    let mut ok = (P::B as usize) * NBAR * NBAR / 8 == P::LEN_SEC
        && P::B < P::D
        && P::D <= 16
        && P::LEN_SEC <= MAX_SEC
        && P::LEN_SE <= MAX_SE
        && N.is_multiple_of(8)
        && N < (1 << 16)
        && P::T_CHI.len() >= 2;
    let mut i = 0;
    while i < P::T_CHI.len() {
        ok = ok && P::T_CHI[i] < (1 << 15);
        i += 1;
    }
    ok
}
const _: () = assert!(sound::<Frodo640, 640>());
const _: () = assert!(sound::<Frodo976, 976>());
const _: () = assert!(sound::<Frodo1344, 1344>());
const _: () = assert!(sound::<EFrodo640, 640>());
const _: () = assert!(sound::<EFrodo976, 976>());
const _: () = assert!(sound::<EFrodo1344, 1344>());
