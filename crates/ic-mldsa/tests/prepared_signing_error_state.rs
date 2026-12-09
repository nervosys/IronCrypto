//! Dedicated test binary verifying that `PreparedSigningKey` constructors and
//! every signing method refuse with `ErrorKind::ModuleErrorState` once the
//! module has entered its error state.
//!
//! Lives in its own integration test binary because `enter_error_state()` is
//! process-global and irreversible.

use ic_core::ErrorKind;

macro_rules! prepare_before_error {
    ($m:ident) => {{
        use ic_mldsa::$m::*;
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        let mut sk = [0u8; SECRET_KEY_LEN];
        assert!(keygen(&[0x33; 32], &mut pk, &mut sk));
        let held = PreparedSigningKey::new(&sk).unwrap();
        let streamed = PreparedSigningKey::new_streamed(&sk).unwrap();
        (sk, held, streamed)
    }};
}

macro_rules! check_after_error {
    ($m:ident, $sk:expr, $held:expr, $streamed:expr) => {{
        use ic_mldsa::$m::*;
        assert_eq!(
            PreparedSigningKey::new(&$sk).unwrap_err().kind(),
            ErrorKind::ModuleErrorState
        );
        assert_eq!(
            PreparedSigningKey::new_streamed(&$sk).unwrap_err().kind(),
            ErrorKind::ModuleErrorState
        );
        let mu = [0u8; MU_LEN];
        let rnd = [0u8; 32];
        for psk in [&$held, &$streamed] {
            let mut sig = [0u8; SIGNATURE_LEN];
            assert_eq!(
                psk.sign(b"m", b"", &rnd, &mut sig).unwrap_err().kind(),
                ErrorKind::ModuleErrorState
            );
            assert_eq!(
                psk.sign_deterministic(b"m", b"", &mut sig)
                    .unwrap_err()
                    .kind(),
                ErrorKind::ModuleErrorState
            );
            assert_eq!(
                psk.sign_prehash(b"m", b"", PreHash::Sha256, &rnd, &mut sig)
                    .unwrap_err()
                    .kind(),
                ErrorKind::ModuleErrorState
            );
            assert_eq!(
                psk.sign_mu(&mu, &rnd, &mut sig).unwrap_err().kind(),
                ErrorKind::ModuleErrorState
            );
        }
    }};
}

#[test]
fn prepared_signing_refuses_in_error_state() {
    let (sk44, h44, s44) = prepare_before_error!(sign44);
    let (sk65, h65, s65) = prepare_before_error!(sign);
    let (sk87, h87, s87) = prepare_before_error!(sign87);

    ic_core::module::enter_error_state();

    check_after_error!(sign44, sk44, h44, s44);
    check_after_error!(sign, sk65, h65, s65);
    check_after_error!(sign87, sk87, h87, s87);
}
