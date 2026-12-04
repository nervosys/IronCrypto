//! JNI entry points for the React Native module's Android side, behind the
//! `jni` feature.
//!
//! Each is the native half of an `external fun` in
//! `bindings/react-native/android/src/main/java/ai/nervosys/ironcrypto/IronCryptoNative.kt`
//! (`tests/header.rs` holds the two lists to each other), and each forwards
//! to the same operation the C entry point of that name calls: the arrays
//! are copied in, the operation runs on the copies, outputs are copied back
//! -- zeroed, if it failed -- and every copy is wiped. Outputs are arrays the
//! caller sized, so no array is created here; the one object made is the
//! version string. Every call returns an `IC_*` status, except
//! `compositeSign`, which returns the signature's length when it succeeds.
//!
//! The JNI function table is declared by hand, as `ironkeys-android` does
//! it: only the five slots used have signatures, and the rest is padding that
//! keeps their offsets. The offsets are those of the Android NDK's `jni.h`
//! (NDK 27.2.12479018, `sysroot/usr/include/jni.h`), confirmed with
//! `_Static_assert(offsetof(struct JNINativeInterface, ...))` under that
//! NDK's clang for aarch64, x86_64, armv7a and i686 at API 30; the test
//! below checks the same offsets against this declaration. These are
//! platform ABI declarations, not cryptography.
#![allow(non_snake_case, non_camel_case_types)]

use crate::{guard, guard_value, ops, IC_ERR_INTERNAL, IC_ERR_LENGTH, IC_ERR_NULL};
use core::ffi::{c_char, c_void};
use ic_core::Zeroizing;
use std::vec::Vec;

/// `jint`.
pub type jint = i32;
/// `jsize`.
pub type jsize = jint;
/// `jbyte`.
pub type jbyte = i8;
/// `jboolean`.
pub type jboolean = u8;
/// `jobject`: an opaque reference.
pub type jobject = *mut c_void;
/// `jbyteArray`: a reference to a `byte[]`.
pub type jbyteArray = jobject;
/// `jstring`: a reference to a `String`.
pub type jstring = jobject;
/// `JNIEnv` in C is a pointer to the function table.
pub type JNIEnv = *const JNINativeInterface;

type Unused = *const c_void;

/// `struct JNINativeInterface`: 233 pointer-sized slots, of which five are
/// declared.
#[repr(C)]
pub struct JNINativeInterface {
    slots_0_166: [Unused; 167],
    /// Slot 167.
    pub NewStringUTF: Option<unsafe extern "C" fn(*mut JNIEnv, *const c_char) -> jstring>,
    slots_168_170: [Unused; 3],
    /// Slot 171.
    pub GetArrayLength: Option<unsafe extern "C" fn(*mut JNIEnv, jbyteArray) -> jsize>,
    slots_172_199: [Unused; 28],
    /// Slot 200.
    pub GetByteArrayRegion:
        Option<unsafe extern "C" fn(*mut JNIEnv, jbyteArray, jsize, jsize, *mut jbyte)>,
    slots_201_207: [Unused; 7],
    /// Slot 208.
    pub SetByteArrayRegion:
        Option<unsafe extern "C" fn(*mut JNIEnv, jbyteArray, jsize, jsize, *const jbyte)>,
    slots_209_227: [Unused; 19],
    /// Slot 228.
    pub ExceptionCheck: Option<unsafe extern "C" fn(*mut JNIEnv) -> jboolean>,
    slots_229_232: [Unused; 4],
}

/// A byte array copied out of Java, wiped when dropped.
type Copy = Zeroizing<Vec<u8>>;

/// The calling thread's environment, for the length of one native call.
struct Env {
    raw: *mut JNIEnv,
}

impl Env {
    /// # Safety
    ///
    /// `raw` must be null or the `JNIEnv*` the VM passed to the native
    /// method now running on this thread.
    unsafe fn new(raw: *mut JNIEnv) -> Result<Self, i32> {
        // SAFETY: when non-null, the VM's JNIEnv points to its table pointer.
        if raw.is_null() || unsafe { (*raw).is_null() } {
            return Err(IC_ERR_NULL);
        }
        Ok(Self { raw })
    }

    fn table(&self) -> &JNINativeInterface {
        // SAFETY: `new` checked both pointers, and the VM keeps the table for
        // the life of the thread's environment.
        unsafe { &**self.raw }
    }

    fn pending_exception(&self) -> bool {
        match self.table().ExceptionCheck {
            // SAFETY: a JNI call on this thread's own environment.
            Some(check) => (unsafe { check(self.raw) }) != 0,
            None => true,
        }
    }

    /// The length of `array`, which must not be null.
    fn length(&self, array: jbyteArray) -> Result<usize, i32> {
        if array.is_null() {
            return Err(IC_ERR_NULL);
        }
        let get = self.table().GetArrayLength.ok_or(IC_ERR_INTERNAL)?;
        // SAFETY: `array` is a non-null local reference the VM passed to this
        // native method, so it is live for the call.
        let n = unsafe { get(self.raw, array) };
        usize::try_from(n).map_err(|_| IC_ERR_INTERNAL)
    }

    /// A copy of `array`. Null is refused, unless `optional`, when it reads
    /// as empty: a message or a context.
    fn read(&self, array: jbyteArray, optional: bool) -> Result<Copy, i32> {
        if array.is_null() && optional {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let n = self.length(array)?;
        let mut copy = Zeroizing::new(std::vec![0u8; n]);
        if n > 0 {
            let get = self.table().GetByteArrayRegion.ok_or(IC_ERR_INTERNAL)?;
            let len = jsize::try_from(n).map_err(|_| IC_ERR_LENGTH)?;
            // SAFETY: `array` is live (see `length`), the region [0, n) is
            // within it because n is its length, and `copy` has n bytes;
            // jbyte and u8 have the same size and alignment.
            unsafe { get(self.raw, array, 0, len, copy.get_mut().as_mut_ptr().cast()) };
            if self.pending_exception() {
                return Err(IC_ERR_INTERNAL);
            }
        }
        Ok(copy)
    }

    /// A zeroed buffer the length of the output array `array`.
    fn output(&self, array: jbyteArray) -> Result<Copy, i32> {
        let n = self.length(array)?;
        Ok(Zeroizing::new(std::vec![0u8; n]))
    }

    /// Copy `data` into `array`, whose length it has.
    fn write(&self, array: jbyteArray, data: &[u8]) -> Result<(), i32> {
        if data.is_empty() {
            return Ok(());
        }
        if self.length(array)? != data.len() {
            return Err(IC_ERR_INTERNAL);
        }
        let set = self.table().SetByteArrayRegion.ok_or(IC_ERR_INTERNAL)?;
        let len = jsize::try_from(data.len()).map_err(|_| IC_ERR_LENGTH)?;
        // SAFETY: `array` is live and exactly `data.len()` long, checked
        // above; jbyte and u8 have the same size and alignment.
        unsafe { set(self.raw, array, 0, len, data.as_ptr().cast()) };
        if self.pending_exception() {
            return Err(IC_ERR_INTERNAL);
        }
        Ok(())
    }
}

/// Run `op` over copies of the inputs and outputs, then copy the outputs
/// back whatever it returned: the operations zero their outputs on failure,
/// so a failed call leaves zeros in Java, not a partial result.
fn finish<T>(env: &Env, op: Result<T, i32>, outputs: &[(jbyteArray, &Copy)]) -> Result<T, i32> {
    let mut written = Ok(());
    for (array, data) in outputs {
        if let Err(e) = env.write(*array, data.get()) {
            written = Err(e);
        }
    }
    let value = op?;
    written.map(|()| value)
}

macro_rules! entry {
    ($name:ident) => {
        concat!(
            "Java_ai_nervosys_ironcrypto_IronCryptoNative_",
            stringify!($name)
        )
    };
}

/// `abiVersion(): Int`.
///
/// # Safety
///
/// Called by the Java VM, with this thread's environment.
#[unsafe(export_name = entry!(abiVersion))]
pub unsafe extern "C" fn abi_version(_env: *mut JNIEnv, _this: jobject) -> jint {
    crate::IC_FFI_ABI_VERSION as jint
}

/// `capabilities(): Int`.
///
/// # Safety
///
/// Called by the Java VM, with this thread's environment.
#[unsafe(export_name = entry!(capabilities))]
pub unsafe extern "C" fn capabilities(_env: *mut JNIEnv, _this: jobject) -> jint {
    crate::ic_ffi_capabilities() as jint
}

/// `version(): String`, or null if the string could not be made.
///
/// # Safety
///
/// Called by the Java VM, with this thread's environment.
#[unsafe(export_name = entry!(version))]
pub unsafe extern "C" fn version(env: *mut JNIEnv, _this: jobject) -> jstring {
    // SAFETY: the VM passes this thread's environment.
    let Ok(env) = (unsafe { Env::new(env) }) else {
        return core::ptr::null_mut();
    };
    match env.table().NewStringUTF {
        // SAFETY: a JNI call on this thread's environment, with a static
        // NUL-terminated ASCII string.
        Some(make) => unsafe { make(env.raw, crate::ic_ffi_version()) },
        None => core::ptr::null_mut(),
    }
}

/// `randomSeed(out: ByteArray): Int`.
///
/// # Safety
///
/// Called by the Java VM, with this thread's environment and live local
/// references.
#[unsafe(export_name = entry!(randomSeed))]
pub unsafe extern "C" fn random_seed(env: *mut JNIEnv, _this: jobject, out: jbyteArray) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let mut buf = env.output(out)?;
        let r = ops::random_seed(buf.get_mut());
        finish(&env, r, &[(out, &buf)])
    })
}

/// `mldsa87Keypair(seed: ByteArray, pk: ByteArray, sk: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(mldsa87Keypair))]
pub unsafe extern "C" fn mldsa87_keypair(
    env: *mut JNIEnv,
    _this: jobject,
    seed: jbyteArray,
    pk: jbyteArray,
    sk: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let seed_in = env.read(seed, false)?;
        let (mut pk_buf, mut sk_buf) = (env.output(pk)?, env.output(sk)?);
        let r = ops::mldsa87_keypair(seed_in.get(), pk_buf.get_mut(), sk_buf.get_mut());
        finish(&env, r, &[(pk, &pk_buf), (sk, &sk_buf)])
    })
}

/// `mldsa87PublicKey(seed: ByteArray, pk: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(mldsa87PublicKey))]
pub unsafe extern "C" fn mldsa87_public_key(
    env: *mut JNIEnv,
    _this: jobject,
    seed: jbyteArray,
    pk: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let seed_in = env.read(seed, false)?;
        let mut pk_buf = env.output(pk)?;
        let r = ops::mldsa87_public_key(seed_in.get(), pk_buf.get_mut());
        finish(&env, r, &[(pk, &pk_buf)])
    })
}

/// `mldsa87Sign(seed, msg, ctx: ByteArray, flags: Int, sig: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(mldsa87Sign))]
pub unsafe extern "C" fn mldsa87_sign(
    env: *mut JNIEnv,
    _this: jobject,
    seed: jbyteArray,
    msg: jbyteArray,
    ctx: jbyteArray,
    flags: jint,
    sig: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let seed_in = env.read(seed, false)?;
        let msg_in = env.read(msg, true)?;
        let ctx_in = env.read(ctx, true)?;
        let mut sig_buf = env.output(sig)?;
        let r = ops::mldsa87_sign_seed(
            seed_in.get(),
            msg_in.get(),
            ctx_in.get(),
            flags as u32,
            sig_buf.get_mut(),
        );
        finish(&env, r, &[(sig, &sig_buf)])
    })
}

/// `mldsa87Verify(pk, msg, ctx, sig: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(mldsa87Verify))]
pub unsafe extern "C" fn mldsa87_verify(
    env: *mut JNIEnv,
    _this: jobject,
    pk: jbyteArray,
    msg: jbyteArray,
    ctx: jbyteArray,
    sig: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let (pk, msg, ctx, sig) = (
            env.read(pk, false)?,
            env.read(msg, true)?,
            env.read(ctx, true)?,
            env.read(sig, false)?,
        );
        ops::mldsa87_verify(pk.get(), msg.get(), ctx.get(), sig.get())
    })
}

/// `p384Generate(scalar: ByteArray, pk: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(p384Generate))]
pub unsafe extern "C" fn p384_generate(
    env: *mut JNIEnv,
    _this: jobject,
    scalar: jbyteArray,
    pk: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let (mut scalar_buf, mut pk_buf) = (env.output(scalar)?, env.output(pk)?);
        let r = ops::p384_generate(scalar_buf.get_mut(), pk_buf.get_mut());
        finish(&env, r, &[(scalar, &scalar_buf), (pk, &pk_buf)])
    })
}

/// The two public-key entry points.
///
/// # Safety
///
/// As for [`random_seed`].
unsafe fn p384_public(
    env: *mut JNIEnv,
    scalar: jbyteArray,
    pk: jbyteArray,
    compressed: bool,
) -> jint {
    guard(|| {
        // SAFETY: forwarded from the caller.
        let env = unsafe { Env::new(env) }?;
        let scalar_in = env.read(scalar, false)?;
        let mut pk_buf = env.output(pk)?;
        let r = ops::p384_public_key(scalar_in.get(), pk_buf.get_mut(), compressed);
        finish(&env, r, &[(pk, &pk_buf)])
    })
}

/// `p384PublicKey(scalar: ByteArray, pk: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(p384PublicKey))]
pub unsafe extern "C" fn p384_public_key(
    env: *mut JNIEnv,
    _this: jobject,
    scalar: jbyteArray,
    pk: jbyteArray,
) -> jint {
    // SAFETY: forwarded from the VM.
    unsafe { p384_public(env, scalar, pk, false) }
}

/// `p384PublicKeyCompressed(scalar: ByteArray, pk: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(p384PublicKeyCompressed))]
pub unsafe extern "C" fn p384_public_key_compressed(
    env: *mut JNIEnv,
    _this: jobject,
    scalar: jbyteArray,
    pk: jbyteArray,
) -> jint {
    // SAFETY: forwarded from the VM.
    unsafe { p384_public(env, scalar, pk, true) }
}

/// `p384Sign(scalar, msg, sig: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(p384Sign))]
pub unsafe extern "C" fn p384_sign(
    env: *mut JNIEnv,
    _this: jobject,
    scalar: jbyteArray,
    msg: jbyteArray,
    sig: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let scalar_in = env.read(scalar, false)?;
        let msg_in = env.read(msg, true)?;
        let mut sig_buf = env.output(sig)?;
        let r = ops::p384_sign(scalar_in.get(), msg_in.get(), sig_buf.get_mut());
        finish(&env, r, &[(sig, &sig_buf)])
    })
}

/// `p384Verify(pk, msg, sig: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(p384Verify))]
pub unsafe extern "C" fn p384_verify(
    env: *mut JNIEnv,
    _this: jobject,
    pk: jbyteArray,
    msg: jbyteArray,
    sig: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let (pk, msg, sig) = (
            env.read(pk, false)?,
            env.read(msg, true)?,
            env.read(sig, false)?,
        );
        ops::p384_verify(pk.get(), msg.get(), sig.get())
    })
}

/// `mldsa87P384Sign(seed, scalar, msg, ctx: ByteArray, flags: Int,
/// mldsaSig, p384Sig: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(mldsa87P384Sign))]
pub unsafe extern "C" fn mldsa87_p384_sign(
    env: *mut JNIEnv,
    _this: jobject,
    seed: jbyteArray,
    scalar: jbyteArray,
    msg: jbyteArray,
    ctx: jbyteArray,
    flags: jint,
    mldsa_sig: jbyteArray,
    p384_sig: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let seed_in = env.read(seed, false)?;
        let scalar_in = env.read(scalar, false)?;
        let msg_in = env.read(msg, true)?;
        let ctx_in = env.read(ctx, true)?;
        let (mut m_buf, mut p_buf) = (env.output(mldsa_sig)?, env.output(p384_sig)?);
        let r = ops::pair_sign(
            seed_in.get(),
            scalar_in.get(),
            msg_in.get(),
            ctx_in.get(),
            flags as u32,
            m_buf.get_mut(),
            p_buf.get_mut(),
        );
        finish(&env, r, &[(mldsa_sig, &m_buf), (p384_sig, &p_buf)])
    })
}

/// `mldsa87P384Verify(mldsaPk, p384Pk, msg, ctx, mldsaSig, p384Sig:
/// ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(mldsa87P384Verify))]
pub unsafe extern "C" fn mldsa87_p384_verify(
    env: *mut JNIEnv,
    _this: jobject,
    mldsa_pk: jbyteArray,
    p384_pk: jbyteArray,
    msg: jbyteArray,
    ctx: jbyteArray,
    mldsa_sig: jbyteArray,
    p384_sig: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let (mpk, ppk, msg, ctx, msig, psig) = (
            env.read(mldsa_pk, false)?,
            env.read(p384_pk, false)?,
            env.read(msg, true)?,
            env.read(ctx, true)?,
            env.read(mldsa_sig, false)?,
            env.read(p384_sig, false)?,
        );
        ops::pair_verify(
            mpk.get(),
            ppk.get(),
            msg.get(),
            ctx.get(),
            msig.get(),
            psig.get(),
        )
    })
}

/// `compositeGenerate(sk: ByteArray, pk: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(compositeGenerate))]
pub unsafe extern "C" fn composite_generate(
    env: *mut JNIEnv,
    _this: jobject,
    sk: jbyteArray,
    pk: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let (mut sk_buf, mut pk_buf) = (env.output(sk)?, env.output(pk)?);
        let r = ops::composite_generate(sk_buf.get_mut(), pk_buf.get_mut());
        finish(&env, r, &[(sk, &sk_buf), (pk, &pk_buf)])
    })
}

/// `compositePublicKey(sk: ByteArray, pk: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(compositePublicKey))]
pub unsafe extern "C" fn composite_public_key(
    env: *mut JNIEnv,
    _this: jobject,
    sk: jbyteArray,
    pk: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let sk_in = env.read(sk, false)?;
        let mut pk_buf = env.output(pk)?;
        let r = ops::composite_public_key(sk_in.get(), pk_buf.get_mut());
        finish(&env, r, &[(pk, &pk_buf)])
    })
}

/// `compositeSign(sk, msg, ctx, sig: ByteArray): Int`: the signature's length
/// on success, a negative status otherwise. `sig` must be at least
/// `IC_COMPOSITE_MAX_SIGNATURE_LEN` bytes.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(compositeSign))]
pub unsafe extern "C" fn composite_sign(
    env: *mut JNIEnv,
    _this: jobject,
    sk: jbyteArray,
    msg: jbyteArray,
    ctx: jbyteArray,
    sig: jbyteArray,
) -> jint {
    guard_value(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let sk_in = env.read(sk, false)?;
        let msg_in = env.read(msg, true)?;
        let ctx_in = env.read(ctx, true)?;
        let mut sig_buf = env.output(sig)?;
        let r = ops::composite_sign(sk_in.get(), msg_in.get(), ctx_in.get(), sig_buf.get_mut());
        finish(&env, r, &[(sig, &sig_buf)])
    })
}

/// `compositeVerify(pk, msg, ctx, sig: ByteArray): Int`.
///
/// # Safety
///
/// As for [`random_seed`].
#[unsafe(export_name = entry!(compositeVerify))]
pub unsafe extern "C" fn composite_verify(
    env: *mut JNIEnv,
    _this: jobject,
    pk: jbyteArray,
    msg: jbyteArray,
    ctx: jbyteArray,
    sig: jbyteArray,
) -> jint {
    guard(|| {
        // SAFETY: the VM passes this thread's environment.
        let env = unsafe { Env::new(env) }?;
        let (pk, msg, ctx, sig) = (
            env.read(pk, false)?,
            env.read(msg, true)?,
            env.read(ctx, true)?,
            env.read(sig, false)?,
        );
        ops::composite_verify(pk.get(), msg.get(), ctx.get(), sig.get())
    })
}

/// A table with every slot empty, for the tests' stand-in VM.
#[cfg(test)]
const EMPTY: JNINativeInterface = JNINativeInterface {
    slots_0_166: [core::ptr::null(); 167],
    NewStringUTF: None,
    slots_168_170: [core::ptr::null(); 3],
    GetArrayLength: None,
    slots_172_199: [core::ptr::null(); 28],
    GetByteArrayRegion: None,
    slots_201_207: [core::ptr::null(); 7],
    SetByteArrayRegion: None,
    slots_209_227: [core::ptr::null(); 19],
    ExceptionCheck: None,
    slots_229_232: [core::ptr::null(); 4],
};

#[cfg(test)]
mod tests {
    //! The entry points against a stand-in for the VM: a table whose five
    //! slots are Rust functions over Rust-owned arrays. It checks the glue --
    //! copies in and out, null and length handling, zeroed outputs on
    //! failure -- and that each entry point agrees with the C one. It cannot
    //! check the real VM, which only a device or emulator run can.
    use super::*;
    use crate::*;
    use core::mem::{offset_of, size_of};
    use std::cell::{Cell, RefCell};

    #[test]
    fn the_table_matches_the_ndk_header() {
        let p = size_of::<usize>();
        assert_eq!(size_of::<JNINativeInterface>(), 233 * p);
        assert_eq!(offset_of!(JNINativeInterface, NewStringUTF), 167 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetArrayLength), 171 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetByteArrayRegion), 200 * p);
        assert_eq!(offset_of!(JNINativeInterface, SetByteArrayRegion), 208 * p);
        assert_eq!(offset_of!(JNINativeInterface, ExceptionCheck), 228 * p);
    }

    /// A Java `byte[]`.
    struct Array(RefCell<Vec<i8>>);

    std::thread_local! {
        static EXCEPTION: Cell<bool> = const { Cell::new(false) };
        static STRING: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// # Safety
    ///
    /// `a` must point to a live `Array`.
    unsafe fn array<'a>(a: jbyteArray) -> &'a Array {
        // SAFETY: the tests pass only pointers to live `Array`s.
        unsafe { &*(a as *const Array) }
    }

    /// The stand-in's `GetArrayLength`.
    ///
    /// # Safety
    ///
    /// Called only by the entry points, with arguments that satisfy JNI's
    /// contract for this slot.
    unsafe extern "C" fn get_len(_: *mut JNIEnv, a: jbyteArray) -> jsize {
        // SAFETY: as for `array`.
        unsafe { array(a) }.0.borrow().len() as jsize
    }

    /// The stand-in's `GetByteArrayRegion`.
    ///
    /// # Safety
    ///
    /// Called only by the entry points, with arguments that satisfy JNI's
    /// contract for this slot.
    unsafe extern "C" fn get_region(
        _: *mut JNIEnv,
        a: jbyteArray,
        at: jsize,
        n: jsize,
        out: *mut jbyte,
    ) {
        // SAFETY: as for `array`.
        let data = unsafe { array(a) }.0.borrow();
        let (at, n) = (at as usize, n as usize);
        if at + n > data.len() {
            EXCEPTION.with(|e| e.set(true));
            return;
        }
        // SAFETY: the entry point passes a buffer of `n` bytes.
        unsafe { core::ptr::copy_nonoverlapping(data[at..].as_ptr(), out, n) };
    }

    /// The stand-in's `SetByteArrayRegion`.
    ///
    /// # Safety
    ///
    /// Called only by the entry points, with arguments that satisfy JNI's
    /// contract for this slot.
    unsafe extern "C" fn set_region(
        _: *mut JNIEnv,
        a: jbyteArray,
        at: jsize,
        n: jsize,
        src: *const jbyte,
    ) {
        // SAFETY: as for `array`.
        let mut data = unsafe { array(a) }.0.borrow_mut();
        let (at, n) = (at as usize, n as usize);
        if at + n > data.len() {
            EXCEPTION.with(|e| e.set(true));
            return;
        }
        // SAFETY: the entry point passes `n` readable bytes.
        unsafe { core::ptr::copy_nonoverlapping(src, data[at..].as_mut_ptr(), n) };
    }

    /// The stand-in's `ExceptionCheck`.
    ///
    /// # Safety
    ///
    /// Called only by the entry points, with arguments that satisfy JNI's
    /// contract for this slot.
    unsafe extern "C" fn exception_check(_: *mut JNIEnv) -> jboolean {
        EXCEPTION.with(|e| e.get()) as jboolean
    }

    /// The stand-in's `NewStringUTF`.
    ///
    /// # Safety
    ///
    /// Called only by the entry points, with arguments that satisfy JNI's
    /// contract for this slot.
    unsafe extern "C" fn new_string(_: *mut JNIEnv, s: *const c_char) -> jstring {
        // SAFETY: the entry point passes a NUL-terminated string.
        let s = unsafe { core::ffi::CStr::from_ptr(s) };
        STRING.with(|v| *v.borrow_mut() = s.to_bytes().to_vec());
        1usize as jstring
    }

    const TABLE: JNINativeInterface = JNINativeInterface {
        NewStringUTF: Some(new_string),
        GetArrayLength: Some(get_len),
        GetByteArrayRegion: Some(get_region),
        SetByteArrayRegion: Some(set_region),
        ExceptionCheck: Some(exception_check),
        ..EMPTY
    };

    fn arr(bytes: &[u8]) -> Array {
        Array(RefCell::new(bytes.iter().map(|&b| b as i8).collect()))
    }

    fn zeros(n: usize) -> Array {
        arr(&std::vec![0u8; n])
    }

    fn bytes(a: &Array) -> Vec<u8> {
        a.0.borrow().iter().map(|&b| b as u8).collect()
    }

    fn r(a: &Array) -> jbyteArray {
        a as *const Array as jbyteArray
    }

    fn with_env<T>(f: impl FnOnce(*mut JNIEnv) -> T) -> T {
        EXCEPTION.with(|e| e.set(false));
        let table: JNIEnv = &TABLE;
        let mut env = table;
        f(&mut env)
    }

    const NUL: jbyteArray = core::ptr::null_mut();

    #[test]
    fn version_and_capabilities() {
        with_env(|env| {
            // SAFETY: the stand-in environment.
            let s = unsafe { version(env, NUL) };
            assert!(!s.is_null());
            STRING.with(|v| assert_eq!(&*v.borrow(), env!("CARGO_PKG_VERSION").as_bytes()));
            // SAFETY: as above.
            assert_eq!(
                unsafe { capabilities(env, NUL) } as u32,
                ic_ffi_capabilities()
            );
            // SAFETY: as above.
            assert_eq!(unsafe { abi_version(env, NUL) } as u32, IC_FFI_ABI_VERSION);
        });
        // SAFETY: a null environment is refused before it is read.
        assert!(unsafe { version(core::ptr::null_mut(), NUL) }.is_null());
    }

    #[test]
    fn the_pair_round_trips_and_matches_the_c_entry_points() {
        let seed = arr(&[7u8; 32]);
        let mut scalar_bytes = [0u8; 48];
        scalar_bytes[47] = 5;
        let scalar = arr(&scalar_bytes);
        let msg = arr(b"request-id-16-by\x01");
        let ctx = arr(b"");
        let (msig, psig) = (
            zeros(IC_MLDSA87_SIGNATURE_LEN),
            zeros(IC_P384_SIGNATURE_LEN),
        );
        let (mpk, ppk) = (
            zeros(IC_MLDSA87_PUBLIC_KEY_LEN),
            zeros(IC_P384_PUBLIC_KEY_COMPRESSED_LEN),
        );
        with_env(|env| {
            // SAFETY: the stand-in environment, with live arrays.
            unsafe {
                assert_eq!(mldsa87_public_key(env, NUL, r(&seed), r(&mpk)), IC_OK);
                assert_eq!(
                    p384_public_key_compressed(env, NUL, r(&scalar), r(&ppk)),
                    IC_OK
                );
                let code = mldsa87_p384_sign(
                    env,
                    NUL,
                    r(&seed),
                    r(&scalar),
                    r(&msg),
                    r(&ctx),
                    IC_SIGN_DETERMINISTIC as jint,
                    r(&msig),
                    r(&psig),
                );
                assert_eq!(code, IC_OK);
                let ok = mldsa87_p384_verify(
                    env,
                    NUL,
                    r(&mpk),
                    r(&ppk),
                    r(&msg),
                    NUL,
                    r(&msig),
                    r(&psig),
                );
                assert_eq!(ok, IC_OK, "a null context reads as empty");
            }
        });

        // The same through the C ABI.
        let (mut m2, mut p2) = (std::vec![0u8; IC_MLDSA87_SIGNATURE_LEN], [0u8; 96]);
        let m = bytes(&msg);
        // SAFETY: valid buffers of the stated lengths.
        let code = unsafe {
            ic_mldsa87_p384_sign(
                [7u8; 32].as_ptr(),
                32,
                scalar_bytes.as_ptr(),
                48,
                m.as_ptr(),
                m.len(),
                core::ptr::null(),
                0,
                IC_SIGN_DETERMINISTIC,
                m2.as_mut_ptr(),
                m2.len(),
                p2.as_mut_ptr(),
                96,
            )
        };
        assert_eq!(code, IC_OK);
        assert_eq!(bytes(&msig), m2);
        assert_eq!(bytes(&psig), p2);

        // A flipped bit fails.
        psig.0.borrow_mut()[10] ^= 1;
        with_env(|env| {
            // SAFETY: as above.
            let code = unsafe {
                mldsa87_p384_verify(
                    env,
                    NUL,
                    r(&mpk),
                    r(&ppk),
                    r(&msg),
                    r(&ctx),
                    r(&msig),
                    r(&psig),
                )
            };
            assert_eq!(code, IC_ERR_VERIFY);
        });
    }

    #[test]
    fn null_and_wrong_length_arrays_are_refused_and_outputs_zeroed() {
        let seed = arr(&[1u8; 32]);
        let short_seed = arr(&[1u8; 31]);
        let sig = arr(&[0xaau8; IC_MLDSA87_SIGNATURE_LEN]);
        let msg = arr(b"m");
        with_env(|env| {
            // SAFETY: the stand-in environment, with live arrays or null.
            unsafe {
                assert_eq!(
                    mldsa87_sign(env, NUL, NUL, r(&msg), NUL, 0, r(&sig)),
                    IC_ERR_NULL
                );
                assert_eq!(
                    mldsa87_sign(env, NUL, r(&seed), r(&msg), NUL, 0, NUL),
                    IC_ERR_NULL
                );
                let code = mldsa87_sign(env, NUL, r(&short_seed), r(&msg), NUL, 0, r(&sig));
                assert_eq!(code, IC_ERR_LENGTH);
            }
        });
        assert!(
            bytes(&sig).iter().all(|&b| b == 0),
            "a failed call leaves zeros"
        );

        let short_sig = zeros(IC_MLDSA87_SIGNATURE_LEN - 1);
        let out = zeros(31);
        with_env(|env| {
            // SAFETY: as above.
            unsafe {
                assert_eq!(
                    mldsa87_sign(env, NUL, r(&seed), r(&msg), NUL, 0, r(&short_sig)),
                    IC_ERR_LENGTH
                );
                assert_eq!(random_seed(env, NUL, r(&out)), IC_ERR_LENGTH);
                assert_eq!(
                    random_seed(core::ptr::null_mut(), NUL, r(&out)),
                    IC_ERR_NULL
                );
            }
        });
    }

    #[test]
    fn keys_generated_through_jni_work_through_the_c_abi() {
        let (scalar, pk) = (zeros(48), zeros(97));
        let seed = zeros(32);
        let (msig, mpk, msk) = (
            zeros(IC_MLDSA87_SIGNATURE_LEN),
            zeros(IC_MLDSA87_PUBLIC_KEY_LEN),
            zeros(IC_MLDSA87_SECRET_KEY_LEN),
        );
        let msg = arr(b"hello");
        with_env(|env| {
            // SAFETY: the stand-in environment, with live arrays.
            unsafe {
                assert_eq!(p384_generate(env, NUL, r(&scalar), r(&pk)), IC_OK);
                assert_eq!(random_seed(env, NUL, r(&seed)), IC_OK);
                assert_eq!(mldsa87_keypair(env, NUL, r(&seed), r(&mpk), r(&msk)), IC_OK);
                assert_eq!(
                    mldsa87_sign(env, NUL, r(&seed), r(&msg), NUL, 0, r(&msig)),
                    IC_OK
                );
                assert_eq!(
                    mldsa87_verify(env, NUL, r(&mpk), r(&msg), NUL, r(&msig)),
                    IC_OK
                );
            }
        });
        assert!(bytes(&seed).iter().any(|&b| b != 0));
        let (s, p, m) = (bytes(&scalar), bytes(&pk), b"hello");
        let mut sig = [0u8; 96];
        // SAFETY: valid buffers of the stated lengths.
        unsafe {
            assert_eq!(
                ic_p384_sign(s.as_ptr(), 48, m.as_ptr(), 5, sig.as_mut_ptr(), 96),
                IC_OK
            );
            assert_eq!(
                ic_p384_verify(p.as_ptr(), 97, m.as_ptr(), 5, sig.as_ptr(), 96),
                IC_OK
            );
        }
        let jsig = arr(&sig);
        with_env(|env| {
            // SAFETY: the stand-in environment, with live arrays.
            let code = unsafe { p384_verify(env, NUL, r(&pk), r(&msg), r(&jsig)) };
            assert_eq!(code, IC_OK);
        });
    }

    #[cfg(not(ic_approved_only))]
    #[test]
    fn the_composite_through_jni() {
        let (sk, pk) = (
            zeros(IC_COMPOSITE_PRIVATE_KEY_LEN),
            zeros(IC_COMPOSITE_PUBLIC_KEY_LEN),
        );
        let pk2 = zeros(IC_COMPOSITE_PUBLIC_KEY_LEN);
        let sig = zeros(IC_COMPOSITE_MAX_SIGNATURE_LEN);
        let (msg, ctx) = (arr(b"approve"), arr(b"ctx"));
        with_env(|env| {
            // SAFETY: the stand-in environment, with live arrays.
            unsafe {
                assert_eq!(composite_generate(env, NUL, r(&sk), r(&pk)), IC_OK);
                assert_eq!(composite_public_key(env, NUL, r(&sk), r(&pk2)), IC_OK);
                let n = composite_sign(env, NUL, r(&sk), r(&msg), r(&ctx), r(&sig));
                assert!(n > IC_MLDSA87_SIGNATURE_LEN as jint, "length {n}");
                let exact = arr(&bytes(&sig)[..n as usize]);
                assert_eq!(
                    composite_verify(env, NUL, r(&pk), r(&msg), r(&ctx), r(&exact)),
                    IC_OK
                );
                assert_eq!(
                    composite_verify(env, NUL, r(&pk), r(&msg), NUL, r(&exact)),
                    IC_ERR_VERIFY
                );
            }
        });
        assert_eq!(bytes(&pk), bytes(&pk2));
    }
}
