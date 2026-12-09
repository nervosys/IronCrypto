//! Key generation refuses once the module is in its error state, without
//! drawing from the RNG.
//!
//! Runs in a test binary of its own because `enter_error_state` is
//! process-global and permanent.

use ic_core::traits::RandomSource;
use ic_core::{ErrorKind, Result};
use ic_ec::p256::{EcdhP256, EcdsaP256Sha256};
use ic_ec::p384::{EcdhP384, EcdsaP384Sha384};
use ic_ec::p521::{EcdhP521, EcdsaP521Sha512};

struct CountingRng {
    byte: u8,
    calls: usize,
}

impl RandomSource for CountingRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        self.calls += 1;
        out.fill(self.byte);
        out[0] = 0x00;
        Ok(())
    }
}

#[test]
fn all_nist_generate_methods_refuse_in_module_error_state() {
    let mut rng = CountingRng {
        byte: 0x37,
        calls: 0,
    };

    // Before the error state: every public `generate` succeeds.
    let (mut sk256, mut pk256) = ([0u8; 32], [0u8; 65]);
    let (mut sk384, mut pk384) = ([0u8; 48], [0u8; 97]);
    let (mut sk521, mut pk521) = ([0u8; 66], [0u8; 133]);
    EcdsaP256Sha256::generate(&mut rng, &mut sk256, &mut pk256).unwrap();
    EcdhP256::generate(&mut rng, &mut sk256, &mut pk256).unwrap();
    EcdsaP384Sha384::generate(&mut rng, &mut sk384, &mut pk384).unwrap();
    EcdhP384::generate(&mut rng, &mut sk384, &mut pk384).unwrap();
    EcdsaP521Sha512::generate(&mut rng, &mut sk521, &mut pk521).unwrap();
    EcdhP521::generate(&mut rng, &mut sk521, &mut pk521).unwrap();
    assert_eq!(rng.calls, 6);

    // Enter error state: every `generate` must refuse with ModuleErrorState
    // and never call the RNG.
    ic_core::module::enter_error_state();
    rng.calls = 0;

    for err in [
        EcdsaP256Sha256::generate(&mut rng, &mut sk256, &mut pk256).unwrap_err(),
        EcdhP256::generate(&mut rng, &mut sk256, &mut pk256).unwrap_err(),
        EcdsaP384Sha384::generate(&mut rng, &mut sk384, &mut pk384).unwrap_err(),
        EcdhP384::generate(&mut rng, &mut sk384, &mut pk384).unwrap_err(),
        EcdsaP521Sha512::generate(&mut rng, &mut sk521, &mut pk521).unwrap_err(),
        EcdhP521::generate(&mut rng, &mut sk521, &mut pk521).unwrap_err(),
    ] {
        assert_eq!(err.kind(), ErrorKind::ModuleErrorState);
    }
    assert_eq!(rng.calls, 0);
}
